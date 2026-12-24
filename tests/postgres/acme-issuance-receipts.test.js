"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, X509Certificate, createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { Client } = require("pg");
const { admitAcmeFileIssuanceReceipt, assertReplayedAcmeFileIssuanceReceipt } = require("../../apps/api/services/certops/acmeFileIssuanceReceipts");

assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /_test$/);
const connection = { host: process.env.DB_HOST, port: Number(process.env.DB_PORT), user: process.env.DB_USER,
  password: process.env.DB_PASSWORD, database: process.env.DB_NAME };

test("PostgreSQL admits a claim-bound receipt and rejects changed replay", async () => {
 const client = new Client(connection); await client.connect();
 const schema = `receipt_${randomUUID().replaceAll("-", "")}`;
 try {
  await client.query(`CREATE SCHEMA "${schema}"`); await client.query(`SET search_path TO "${schema}"`);
  await client.query(`CREATE TABLE workspaces(id uuid primary key); CREATE TABLE certops_agents(id uuid primary key); CREATE TABLE managed_certificates(workspace_id uuid,id uuid,fingerprint_sha256 text,unique(workspace_id,id)); CREATE TABLE certops_certificate_identities(workspace_id uuid,id uuid,fingerprint_sha256 text,unique(workspace_id,id)); CREATE TABLE certops_management_periods(workspace_id uuid,id uuid,managed_certificate_id uuid); CREATE TABLE certificate_jobs(workspace_id uuid,id uuid,claim_id uuid,attempt_count int,claimed_by_agent_id uuid,assigned_agent_id uuid,status text,mode text,operation text CONSTRAINT certificate_jobs_operation_check CHECK (operation IN ('issue','renew')),subject_type text,subject_id text,management_period_id uuid,payload jsonb, unique(workspace_id,id)); CREATE TABLE certificate_evidence(workspace_id uuid,job_id uuid,claim_id uuid,attempt_count int,created_by_agent_id uuid,evidence_type text,metadata jsonb);`);
  await client.query(fs.readFileSync(path.join(__dirname,"../../apps/api/migrations/140-certops-acme-file-issuance-receipts.sql"),"utf8"));
  const [w,a,j,c,m,i,p] = Array.from({length:7},randomUUID); const cert = new X509Certificate(fs.readFileSync(path.resolve(__dirname,"../../packages/agent/src/verify/fixtures/selfsigned.crt.pem"))).toString(); const fingerprint = createHash("sha256").update(new X509Certificate(cert).raw).digest("hex");
  const receipt={operationId:j,accountId:"a".repeat(32),accountUri:"https://ca.example/account/1",directoryUrl:"https://ca.example/directory",certificatePem:cert,issuerPem:cert,certificateSha256:fingerprint,issuerSha256:fingerprint};
  await client.query('INSERT INTO workspaces VALUES($1)',[w]); await client.query('INSERT INTO certops_agents VALUES($1)',[a]);
  await client.query('INSERT INTO managed_certificates VALUES($1,$2,$3)',[w,m,fingerprint]); await client.query('INSERT INTO certops_certificate_identities VALUES($1,$2,$3)',[w,i,fingerprint]); await client.query('INSERT INTO certops_management_periods VALUES($1,$2,$3)',[w,p,m]);
  const payload={target:{type:"domain"},keyMode:"agent-local",caEndpoint:receipt.directoryUrl,certbotAccount:{accountId:receipt.accountId,accountUri:receipt.accountUri,directoryUrl:receipt.directoryUrl}};
  await client.query("INSERT INTO certificate_jobs VALUES($1,$2,$3,1,$4,$4,'succeeded','real','renew','managed_certificate',$5,$6,$7)",[w,j,c,a,m,p,payload]);
  await client.query("INSERT INTO certificate_evidence VALUES($1,$2,$3,1,$4,'validation.passed',$5)",[w,j,c,a,{step:"verify",fingerprintSha256:fingerprint}]);
  const args={client,agent:{id:a,workspaceId:w},jobId:j,claimId:c,attemptCount:1,receipt};
  await client.query('BEGIN'); await admitAcmeFileIssuanceReceipt(args); await client.query('COMMIT');
  await client.query("UPDATE managed_certificates SET fingerprint_sha256 = $3 WHERE workspace_id = $1 AND id = $2", [w, m, "b".repeat(64)]);
  const replay = { client, workspaceId: w, jobId: j, receipt };
  await assertReplayedAcmeFileIssuanceReceipt(replay);
  await assert.rejects(assertReplayedAcmeFileIssuanceReceipt({ ...replay, receipt: { ...receipt, operationId: "different" } }),
    { code: "CERTOPS_AGENT_RESULT_STATUS_INVALID" });
  await assert.rejects(assertReplayedAcmeFileIssuanceReceipt({ ...replay, receipt: undefined }),
    { code: "CERTOPS_AGENT_RESULT_STATUS_INVALID" });
 } finally { await client.query(`DROP SCHEMA IF EXISTS "${schema}" CASCADE`); await client.end(); }
});
