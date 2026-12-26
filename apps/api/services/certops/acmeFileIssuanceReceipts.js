"use strict";

const { X509Certificate, createHash } = require("node:crypto");

// A renewal names no account. The agent answers with the account that its
// local mapping selects for the registration, so this evidence is optional.
function acceptsAccountEvidence({ operation, payload, mode, subjectType, env }) {
  return operation === "renew" && mode === "real" && subjectType === "managed_certificate" &&
    !payload?.certbotAccount && !payload?.publication && !payload?.materialDeployment &&
    typeof payload?.caEndpoint === "string" && (payload.acmeKind ?? "certbot") === "certbot" &&
    ["agent-local", "proxy-agent-local"].includes(payload.keyMode ?? "agent-local") &&
    !["windows-cert-store", "windows-iis"].includes(payload.target?.type) &&
    require("./issuerRevocationJobs").isCoreIssuerRevocationDeployment(env);
}

// The certificate is already installed, so unusable evidence only leaves the
// new certificate without CA revocation. It never changes the renewal result.
async function recordAccountEvidence({ client, ...claim }) {
  await client.query("SAVEPOINT acme_account_evidence");
  try {
    await admitAcmeFileIssuanceReceipt({ client, ...claim });
    await client.query("RELEASE SAVEPOINT acme_account_evidence");
    return true;
  } catch (_) {
    await client.query("ROLLBACK TO SAVEPOINT acme_account_evidence");
    return false;
  }
}

// Call only within the credential-fenced evidence transaction after the claim
// owner and sequence have been checked. No revocation authority is granted here.
async function admitAcmeFileIssuanceReceipt({ client, agent, jobId, claimId, attemptCount, receipt }) {
  const fail = () => { throw new Error("Invalid ACME file issuance receipt"); };
  if (!client || !agent?.id || !agent?.workspaceId || !jobId || !claimId || !Number.isSafeInteger(attemptCount) || attemptCount < 1 || !receipt) fail();
  const bounded = (s, n) => typeof s === "string" && s.length > 0 && s.length <= n && s.trim() === s;
  const boundedPem = s => typeof s === "string" && s.length > 0 && s.length <= 32768;
  if (receipt.operationId !== String(jobId) || !bounded(receipt.operationId, 128) || !bounded(receipt.accountId, 512) || !bounded(receipt.directoryUrl, 2048) || !bounded(receipt.accountUri, 2048) || !boundedPem(receipt.certificatePem) || !boundedPem(receipt.issuerPem)) fail();
  let directory, account, leaf, issuer;
  try {
    directory = new URL(receipt.directoryUrl); account = new URL(receipt.accountUri);
    leaf = new X509Certificate(receipt.certificatePem); issuer = new X509Certificate(receipt.issuerPem);
  } catch { fail(); }
  // Parsing ignores what follows the first certificate, and this text is stored.
  // The agent sends exactly the form that Node.js writes.
  if (receipt.certificatePem !== leaf.toString() || receipt.issuerPem !== issuer.toString()) fail();
  if (directory.protocol !== "https:" || account.protocol !== "https:" || directory.username || directory.password || account.username || account.password || directory.hash || account.hash || account.origin !== directory.origin || !leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) fail();
  const hash = cert => createHash("sha256").update(cert.raw).digest("hex");
  const fingerprint = hash(leaf), issuerFingerprint = hash(issuer);
  if (receipt.certificateSha256 !== fingerprint || receipt.issuerSha256 !== issuerFingerprint) fail();
  const result = await client.query(`SELECT j.id, mc.id AS managed_certificate_id FROM certificate_jobs j
    JOIN managed_certificates mc ON mc.workspace_id=j.workspace_id AND mc.id::text=j.subject_id
    JOIN certops_management_periods mp ON mp.workspace_id=j.workspace_id AND mp.id=j.management_period_id AND mp.managed_certificate_id=mc.id
    WHERE j.workspace_id=$1 AND j.id=$2::uuid AND j.claim_id=$3::uuid AND j.attempt_count=$4
      AND j.claimed_by_agent_id=$5::uuid
      AND j.status='succeeded' AND mc.fingerprint_sha256=$7
      AND j.mode='real' AND j.operation IN ('issue','renew')
      AND j.payload->'target'->>'type' IN ('domain','endpoint','kubernetes','appliance','load-balancer','external')
      AND COALESCE(j.payload->>'keyMode','agent-local') IN ('agent-local','proxy-agent-local') AND j.payload->>'caEndpoint'=$6
      AND CASE WHEN j.payload ? 'certbotAccount' THEN j.assigned_agent_id=$5::uuid
          AND j.payload->'certbotAccount'->>'directoryUrl'=$6
          AND j.payload->'certbotAccount'->>'accountId'=$8
          AND j.payload->'certbotAccount'->>'accountUri'=$9
        ELSE j.operation='renew' END
      AND j.subject_type='managed_certificate'
      AND EXISTS (SELECT 1 FROM certificate_evidence e WHERE e.workspace_id=j.workspace_id
        AND e.job_id=j.id AND e.claim_id=j.claim_id AND e.attempt_count=j.attempt_count
        AND e.created_by_agent_id=$5::uuid AND e.evidence_type='validation.passed'
        AND e.metadata->>'step'='verify' AND e.metadata->>'fingerprintSha256'=$7)
    FOR UPDATE`, [agent.workspaceId, jobId, claimId, attemptCount, agent.id, receipt.directoryUrl, fingerprint, receipt.accountId, receipt.accountUri]);
  if (result.rows.length !== 1) fail();
  const identity = await client.query(`SELECT id FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=$2 FOR SHARE`, [agent.workspaceId, fingerprint]);
  if (identity.rows.length !== 1) fail();
  const identityId = String(identity.rows[0].id);
  const managedCertificateId = String(result.rows[0].managed_certificate_id);
  const existing = await client.query(`SELECT managed_certificate_id::text, certificate_identity_id::text, issuer_pem, operation_id, claim_id::text, attempt_count, agent_id::text, fingerprint_sha256, issuer_fingerprint_sha256, certificate_pem, directory_url, account_id, account_uri FROM certops_acme_file_issuance_receipts WHERE workspace_id=$1 AND job_id=$2 FOR UPDATE`, [agent.workspaceId, jobId]);
  if (existing.rows.length) {
    const row = existing.rows[0];
    if (row.managed_certificate_id !== managedCertificateId || row.certificate_identity_id !== identityId || row.issuer_pem !== receipt.issuerPem || row.operation_id !== receipt.operationId || row.claim_id !== claimId || row.attempt_count !== attemptCount || row.agent_id !== agent.id || row.fingerprint_sha256 !== fingerprint || row.issuer_fingerprint_sha256 !== issuerFingerprint || row.certificate_pem !== receipt.certificatePem || row.directory_url !== receipt.directoryUrl || row.account_id !== receipt.accountId || row.account_uri !== receipt.accountUri) fail();
    return { fingerprintSha256: fingerprint, issuerFingerprintSha256: issuerFingerprint, duplicate: true };
  }
  await client.query(`INSERT INTO certops_acme_file_issuance_receipts
    (workspace_id,job_id,claim_id,attempt_count,agent_id,operation_id,fingerprint_sha256,issuer_fingerprint_sha256,certificate_pem,directory_url,account_id,account_uri,managed_certificate_id,certificate_identity_id,issuer_pem)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
  [agent.workspaceId, jobId, claimId, attemptCount, agent.id, receipt.operationId, fingerprint, issuerFingerprint, receipt.certificatePem, receipt.directoryUrl, receipt.accountId, receipt.accountUri, managedCertificateId, identityId, receipt.issuerPem]);
  return { fingerprintSha256: fingerprint, issuerFingerprintSha256: issuerFingerprint };
}

// Terminal retries use the stored receipt, so replacing the registration's
// active leaf cannot change whether the original result was accepted.
async function assertReplayedAcmeFileIssuanceReceipt({ client, workspaceId, jobId, receipt }) {
  const { rows: [stored] } = await client.query(
    `SELECT operation_id AS "operationId", account_id AS "accountId", account_uri AS "accountUri",
            directory_url AS "directoryUrl", certificate_pem AS "certificatePem",
            fingerprint_sha256 AS "certificateSha256", issuer_pem AS "issuerPem",
            issuer_fingerprint_sha256 AS "issuerSha256"
       FROM certops_acme_file_issuance_receipts WHERE workspace_id = $1 AND job_id = $2`,
    [workspaceId, jobId],
  );
  if (!stored && !receipt) return;
  if (!stored || !receipt || Object.keys(receipt).length !== Object.keys(stored).length ||
      !Object.keys(stored).every(key => stored[key] === receipt[key])) {
    throw Object.assign(new Error("Replayed ACME file issuance receipt differs from the committed result"), {
      code: "CERTOPS_AGENT_RESULT_STATUS_INVALID",
    });
  }
}

module.exports = { acceptsAccountEvidence, admitAcmeFileIssuanceReceipt, assertReplayedAcmeFileIssuanceReceipt, recordAccountEvidence };
