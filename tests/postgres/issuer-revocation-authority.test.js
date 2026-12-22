"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { Client } = require("pg");
const { loadAuthorizedIssuerRevocation } = require("../../apps/api/services/certops/issuerRevocationJobs");
const { computeJobPayloadApprovalHash } = require("../../apps/api/services/certops/jobApprovals");

assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /_test$/);
const connection = { host: process.env.DB_HOST, port: Number(process.env.DB_PORT), user: process.env.DB_USER,
  password: process.env.DB_PASSWORD, database: process.env.DB_NAME };

test("issuer authority rechecks workspace policy revision and issuance binding in PostgreSQL", async () => {
  const db = new Client(connection);
  await db.connect();
  const schema = `issuer_${randomUUID().replaceAll("-", "")}`;
  try {
    await db.query(`CREATE SCHEMA "${schema}"`);
    await db.query(`SET search_path TO "${schema}"`);
    await db.query(`CREATE TABLE workspaces(id uuid primary key, created_by int, certops_manual_rollout_revision bigint, certops_require_approval_always boolean, certops_paused boolean);
      CREATE TABLE workspace_memberships(workspace_id uuid,user_id int,role text);
      CREATE TABLE certops_agents(id uuid primary key,workspace_id uuid,agent_id text,platform text,status text);
      CREATE TABLE managed_certificates(id uuid,workspace_id uuid,fingerprint_sha256 text,status text);
      CREATE TABLE certops_management_periods(id uuid,workspace_id uuid,managed_certificate_id uuid,current_identity_id uuid,ended_at timestamptz);
      CREATE TABLE certops_certificate_identities(id uuid,workspace_id uuid,fingerprint_sha256 text,lifecycle_status text);
      CREATE TABLE certificate_jobs(id uuid,workspace_id uuid,status text);
      CREATE TABLE certops_acme_file_issuance_receipts(job_id uuid,workspace_id uuid,certificate_identity_id uuid,agent_id uuid,managed_certificate_id uuid,fingerprint_sha256 text,issuer_fingerprint_sha256 text,certificate_pem text,issuer_pem text,directory_url text,account_id text,account_uri text,created_at timestamptz);`);
    const [workspaceId,agentId,registrationId,identityId,sourceId,periodId]=Array.from({length:6},randomUUID);
    const fingerprint="a".repeat(64), issuer="b".repeat(64), requester=10, approver=11;
    await db.query("INSERT INTO workspaces VALUES($1,$2,1,true,false)",[workspaceId,requester]);
    await db.query("INSERT INTO workspace_memberships VALUES($1,$2,'admin')",[workspaceId,approver]);
    await db.query("INSERT INTO certops_agents VALUES($1,$2,'agent-wire','linux','active')",[agentId,workspaceId]);
    await db.query("INSERT INTO managed_certificates VALUES($1,$2,$3,'active')",[registrationId,workspaceId,fingerprint]);
    await db.query("INSERT INTO certops_certificate_identities VALUES($1,$2,$3,'active')",[identityId,workspaceId,fingerprint]);
    await db.query("INSERT INTO certops_management_periods VALUES($1,$2,$3,$4,NULL)",[periodId,workspaceId,registrationId,identityId]);
    await db.query("INSERT INTO certificate_jobs VALUES($1,$2,'succeeded')",[sourceId,workspaceId]);
    await db.query("INSERT INTO certops_acme_file_issuance_receipts VALUES($1,$2,$3,$4,$5,$6,$7,'leaf','issuer','https://ca.example/directory','account','https://ca.example/account/1',NOW())",[sourceId,workspaceId,identityId,agentId,registrationId,fingerprint,issuer]);
    const snapshot={workspaceId,registrationId,agentId:"agent-wire",operationId:"op",accountId:"account",accountUri:"https://ca.example/account/1",directoryUrl:"https://ca.example/directory",certificateSha256:fingerprint,issuerSha256:issuer,reason:1};
    const payload={issuerRevocation:snapshot,issuerRevocationReceiptJobId:sourceId,issuerRevocationPolicyRevision:"1",issuerRevocationRequiresIndependentApproval:true};
    const job={workspace_id:workspaceId,subject_id:registrationId,assigned_agent_id:agentId,certificate_identity_id:identityId,requested_by_user_id:requester,source:"api",payload,approved_at:new Date(),approved_by_user_id:approver,approved_payload_hash:computeJobPayloadApprovalHash(payload),approved_canonical_intent_hash:"fixture"};
    const agent={id:agentId}; const env={TT_MODE:"core",TT_DEPLOYMENT:"self-hosted"};
    const current=async()=>Boolean(await loadAuthorizedIssuerRevocation(db,job,agent,env));
    await db.query("BEGIN"); assert.equal(await current(),true); await db.query("COMMIT");
    await db.query("UPDATE workspaces SET certops_manual_rollout_revision=2 WHERE id=$1",[workspaceId]);
    await db.query("BEGIN"); assert.equal(await current(),false); await db.query("COMMIT");
    await db.query("UPDATE workspaces SET certops_manual_rollout_revision=1 WHERE id=$1",[workspaceId]);
    await db.query("BEGIN"); assert.equal(await current(),true); await db.query("COMMIT");
    await db.query("UPDATE certops_acme_file_issuance_receipts SET account_id='different' WHERE job_id=$1",[sourceId]);
    await db.query("BEGIN"); assert.equal(await current(),false); await db.query("COMMIT");
  } finally { await db.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); await db.end(); }
});
