"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { loadAssignedGroupIds, replaceAssetContactGroups } = require("../../../apps/api/src/shared/replaceAssetContactGroups");

// Seed only the monitored endpoint and its assignments. Issue and renew through
// the installed agent. A normal IIS renewal never requests token separation.
async function attachMonitor({ pool, workspaceId, actor, before, domain }) {
  const token = before.token_id;
  assert.ok(token);
  await replaceAssetContactGroups({ client: pool, workspaceId, kind: "token", assetId: token, ids: ["ops", "alerts"] });
  const { rows: [monitor] } = await pool.query(
    `INSERT INTO domain_monitors(workspace_id,url,created_by,token_id,ssl_fingerprint,ssl_valid_to)
     VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
    [workspaceId, "https://" + domain, actor, token, before.fingerprint_sha256, before.not_after]);
  const alertKey = "token_expiry:" + token + ":30";
  await pool.query(`INSERT INTO alert_queue(user_id,token_id,alert_key,threshold_days,due_date,status)
    VALUES($1,$2,$3,30,CURRENT_DATE + 1,'pending')`, [actor, token, alertKey]);
  return { monitor: monitor.id, alertKey };
}

async function verifyGroups({ pool, workspaceId, before, after, monitor, alertKey }) {
  assert.ok(after.token_id);
  assert.notEqual(after.token_id, before.token_id, "Windows Store renewal must leave the endpoint on its old token");
  assert.notEqual(after.fingerprint_sha256, before.fingerprint_sha256);
  for (const token of [before.token_id, after.token_id]) {
    const ids = await loadAssignedGroupIds({ client: pool, workspaceId, kind: "token", assetId: token });
    assert.deepEqual(ids.sort(), ["alerts", "ops"]);
    const mirror = await pool.query("SELECT contact_group_id FROM tokens WHERE workspace_id=$1 AND id=$2", [workspaceId, token]);
    assert.equal(mirror.rows[0].contact_group_id, "alerts");
  }
  const result = await pool.query(`SELECT m.token_id,m.ssl_fingerprint,a.status FROM domain_monitors m
    JOIN alert_queue a ON a.token_id=m.token_id AND a.alert_key=$3
    WHERE m.workspace_id=$1 AND m.id=$2`, [workspaceId, monitor, alertKey]);
  assert.deepEqual(result.rows, [{ token_id: before.token_id, ssl_fingerprint: before.fingerprint_sha256, status: "pending" }]);
}

function buildStoreIssue({ domain, keyProfile, caEndpoint }) {
  return { operation: "issue", payload: {
    target: { type: "windows-cert-store", store: "My", reference: domain }, sans: [domain],
    ...keyProfile, caEndpoint, commandRef: "qualification-acmesh", acmeKind: "acme.sh",
    dnsProvider: "pebble-challtestsrv", dnsZone: "example.test",
  } };
}

async function qualify({ pool, workspaceId, agentId, publicSession, domain, caEndpoint, ps,
  worker, waitUntil, keyProfile, ownedJobs, state }) {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1");
  assert.equal(process.env.CERTOPS_WINDOWS_PACKAGE, "generic");
  assert.match(domain, /^certops-store-[a-f0-9]{12}\.example\.test$/);
  assert.ok(["127.0.0.1", "localhost"].includes(new URL(caEndpoint).hostname));
  const { rows: [owner] } = await pool.query(
    "SELECT id FROM certops_agents WHERE workspace_id=$1 AND agent_id=$2 AND retired_at IS NULL",
    [workspaceId, agentId]);
  assert.ok(owner?.id);
  state.agent = owner.id;
  state.jobs = [];
  const submit = async body => {
    const result = await publicSession.request(`/api/v1/workspaces/${workspaceId}/certops/jobs`, "POST",
      { ...body, assignedAgentId: owner.id, idempotencyKey: randomUUID() });
    assert.equal(result.status, 201, result.body?.code);
    const { job } = result.body;
    assert.ok(job.id && job.subjectId);
    if (body.operation === "issue") state.certificate = job.subjectId;
    assert.equal(job.subjectId, state.certificate);
    ownedJobs.push(job.id);
    state.jobs.push(job.id);
    assert.notEqual(job.status, "pending_approval");
    await waitUntil(async () => {
      const { rows: [r] } = await pool.query(
        "SELECT status FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [workspaceId, job.id]);
      assert.ok(r && !["failed", "cancelled", "orphaned_unknown_effect", "rejected"].includes(r.status), "Store order failed");
      return r.status === "succeeded";
    });
    const row = await waitUntil(async () => {
      await worker.drainCertOpsOutbox({ dbPool: pool, log: { debug() {}, info() {}, warn() {}, error() {} }, env: process.env });
      const { rows } = await pool.query(`SELECT m.token_id,m.fingerprint_sha256,m.not_after
        FROM managed_certificates m JOIN certops_acme_store_enrollments e
        ON e.workspace_id=m.workspace_id AND e.certificate_id=m.id
        WHERE m.workspace_id=$1 AND m.id=$2 AND e.original_job_id=$3 AND e.agent_id=$4 AND e.state='installed'
          AND m.profile_id IS NOT NULL AND m.token_id IS NOT NULL
          AND e.fingerprint_sha256=certops_normalize_fingerprint(m.fingerprint_sha256)`,
      [workspaceId, state.certificate, job.id, owner.id]);
      return rows[0];
    });
    const hash = row.fingerprint_sha256.replaceAll(":", "").toUpperCase();
    assert.match(hash, /^[A-F0-9]{64}$/);
    const proof = ps(`$sha=[Security.Cryptography.SHA256]::Create()
      try {
        $leaf=@(Get-ChildItem Cert:\\LocalMachine\\My | Where-Object {
          [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-','') -eq '${hash}'
        })
        if($leaf.Count -ne 1 -or !$leaf[0].HasPrivateKey){throw 'Installed leaf missing'}
        $key=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($leaf[0])
        try {[string]$key.Key.ExportPolicy} finally {$key.Dispose()}
      } finally {$sha.Dispose()}`);
    assert.equal(proof, "None");
    return row;
  };
  const before = await submit(buildStoreIssue({ domain, keyProfile, caEndpoint }));
  state.endpoint = await attachMonitor({ pool, workspaceId, actor: publicSession.userId, before, domain });
  const after = await submit({ operation: "renew", subjectType: "managed_certificate", subjectId: state.certificate, payload: {} });
  await verifyGroups({ pool, workspaceId, before, after, ...state.endpoint });
}

async function removeFixtureRows({ pool, workspaceId, state }) {
  if (!state.certificate) return;
  if (state.endpoint) {
    await pool.query(`DELETE FROM alert_queue a USING domain_monitors m
      WHERE m.workspace_id=$1 AND m.id=$2 AND m.token_id=a.token_id AND a.alert_key=$3`,
    [workspaceId, state.endpoint.monitor, state.endpoint.alertKey]);
    await pool.query("DELETE FROM domain_monitors WHERE workspace_id=$1 AND id=$2", [workspaceId, state.endpoint.monitor]);
  }
  await pool.query(`DELETE FROM certops_acme_store_enrollments WHERE workspace_id=$1 AND certificate_id=$2
    AND agent_id=$3 AND original_job_id=ANY($4::uuid[]) AND current_job_id=original_job_id`,
  [workspaceId, state.certificate, state.agent, state.jobs]);
}

module.exports = { buildStoreIssue, qualify, attachMonitor, verifyGroups, removeFixtureRows };
