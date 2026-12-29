"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const tls = require("node:tls");

// Pebble has a disposable root. Pin the exact leaf we just read from the deployment.
async function verifyServedLeaf(port, servername, expected) {
  await new Promise((resolve, reject) => {
    const socket = tls.connect({ host: "127.0.0.1", port, servername, rejectUnauthorized: false }, () => {
      try {
        assert.equal(socket.getPeerCertificate().fingerprint256, expected.fingerprint256);
        resolve();
      } catch (error) {
        reject(error);
      } finally {
        socket.destroy();
      }
    });
    socket.setTimeout(10_000, () => socket.destroy(new Error("TLS readback timed out")));
    socket.once("error", reject);
  });
}

// Submit without a session cookie. Only the two human users get sessions.
async function renewByToken({ origin, owner, reviewer, certificateId, finishedJob }) {
  const { pool, workspaceId } = owner;
  const base = `/api/v1/workspaces/${workspaceId}`;
  const { rows } = await pool.query(
    `SELECT i.id FROM certops_certificate_identities i JOIN managed_certificates mc
       ON mc.workspace_id = i.workspace_id
      AND certops_normalize_fingerprint(mc.fingerprint_sha256) = i.fingerprint_sha256
      WHERE mc.workspace_id = $1 AND mc.id = $2`, [workspaceId, certificateId],
  );
  assert.equal(rows.length, 1, "issued identity must be discoverable");
  const created = await owner.request(`${base}/automation-tokens`, "POST", {
    name: "Renewal pipeline", scopes: ["renew"], expires_in_days: 1,
  });
  assert.equal(created.status, 201, "create renewal token");
  const { token, plaintextToken } = created.body;
  async function call(route, body, expected) {
    const response = await fetch(new URL(`${base}/automation-renewals/${route}`, origin), {
      method: body ? "POST" : "GET",
      headers: { authorization: `Bearer ${plaintextToken}`, "content-type": "application/json" },
      body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    });
    const result = await response.json();
    assert.equal(response.status, expected, `${route}: HTTP ${response.status} ${result.code || ""}`);
    return result;
  }
  try {
    const { planId, planHash } = await call("preview", { identityId: rows[0].id }, 201);
    const request = { planId, planHash, requestId: randomUUID() };
    const submitted = await call("requests", request, 201);
    const { jobId, requestRecordId } = submitted;
    assert.equal(submitted.state, "pending_approval");
    const replay = await call("requests", request, 200);
    assert.equal(replay.replayed, true);
    assert.equal(replay.jobId, jobId);
    assert.equal(replay.requestRecordId, requestRecordId);
    const approval = `${base}/certops/jobs/${jobId}/approve`;
    const denied = await owner.request(approval, "POST", {});
    assert.equal(denied.status, 403);
    assert.equal(denied.body.code, "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN");
    const approved = await reviewer.request(approval, "POST", {});
    assert.equal(approved.status, 200, "independent approval");
    const job = await finishedJob(jobId);
    assert.equal(job.status, "succeeded", job.errorCode || "renewal did not succeed");
    const final = await call(`requests/${requestRecordId}`, null, 200);
    assert.equal(final.jobId, jobId);
    assert.equal(final.state, "succeeded");
    const events = await pool.query(
      `SELECT actor_user_id, metadata FROM audit_events
        WHERE workspace_id = $1 AND action = 'AUTOMATION_RENEWAL_REQUESTED'
          AND metadata->>'job_id' = $2`, [workspaceId, jobId],
    );
    assert.equal(events.rowCount, 1);
    assert.equal(events.rows[0].actor_user_id, null);
    assert.equal(events.rows[0].metadata.automation_token_id, token.id);
    assert.ok(!JSON.stringify(events.rows).includes(plaintextToken));
    return jobId;
  } finally {
    const revoked = await owner.request(`${base}/automation-tokens/${token.id}`, "DELETE");
    assert.equal(revoked.status, 200, "revoke renewal token");
  }
}

module.exports = { renewByToken, verifyServedLeaf };
