"use strict";

const assert = require("node:assert/strict");
const { randomUUID, createHash, X509Certificate } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { Client, Pool } = require("pg");
const { migrations } = require("../../apps/api/migrations/migrate");
const { persistAgentDiscoveryEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
const { isObservedCertificateCompromised } = require("../../apps/api/services/certops/certificateSecurity");
const { listCertificateIdentities, retireCertificateIdentity, stopManagingSource } = require("../../apps/api/services/certops/certificateIdentity");
const { countActiveManagedCertificatesWithClient, importPublicCertificates, listManagedCertificates } = require("../../apps/api/services/certops/inventory");

const pem = readFileSync(join(__dirname, "../fixtures/certops-public-observation.txt"), "utf8");
const certificate = new X509Certificate(pem);
const fingerprint = certificate.fingerprint256.replaceAll(":", "").toLowerCase();
const connection = {
  host: process.env.DB_HOST || "localhost",
  port: Number(process.env.DB_PORT || 5432),
  user: process.env.DB_USER || "tokentimer",
  password: process.env.DB_PASSWORD || "password",
};
const database = `certops_unmanaged_agent_${process.pid}_${Date.now()}`;

describe("Quota-blocked agent observations on real PostgreSQL", function () {
  this.timeout(120000);
  let db, userId;
  before(async () => {
    const admin = new Client({ ...connection, database: process.env.DB_NAME || "tokentimer" });
    await admin.connect();
    await admin.query(`CREATE DATABASE ${database}`);
    await admin.end();
    db = new Pool({ ...connection, database });
    for (const migration of migrations) await db.query(migration.sql);
    userId = (await db.query(`INSERT INTO users(email,email_original,display_name,password_hash,auth_method)
      VALUES('unmanaged-agent@example.test','unmanaged-agent@example.test','Observation Test','x','local') RETURNING id`)).rows[0].id;
  });
  after(async () => {
    if (db) await db.end();
    const admin = new Client({ ...connection, database: process.env.DB_NAME || "tokentimer" });
    await admin.connect();
    await admin.query(`DROP DATABASE IF EXISTS ${database} WITH (FORCE)`);
    await admin.end();
  });
  async function agent(limit = 0, existingWorkspace = null) {
    const workspaceId = existingWorkspace || (await db.query(`INSERT INTO workspaces(id,name,plan,created_by,certops_managed_identity_limit)
      VALUES(gen_random_uuid(),'Quota observation test','oss',$1,$2) RETURNING id`, [userId, limit])).rows[0].id;
    const agentId = `observation-${randomUUID()}`;
    const row = (await db.query(`INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
      VALUES($1,$2,'test','1.0.0',$3,$4) RETURNING id`,
    [workspaceId, agentId, `ttagent_${randomUUID().replaceAll("-", "").slice(0, 16)}`,
      createHash("sha256").update(agentId).digest("hex")])).rows[0];
    return bindAuthenticatedCredential({ id: row.id, workspaceId, agentId, hostname: "observation.example.test" }, agentId);
  }
  function observation(filePath, overrides = {}) {
    return {
      evidenceId: randomUUID(), eventType: "certificate.observed",
      observedAt: new Date(Date.now() - 60000).toISOString(), fingerprintSha256: fingerprint,
      metadata: [
        { name: "filePath", value: filePath },
        { name: "certificatePem", value: pem },
        { name: "subject", value: certificate.subject },
        { name: "issuer", value: certificate.issuer },
        { name: "notBefore", value: new Date(certificate.validFrom).toISOString() },
        { name: "notAfter", value: new Date(certificate.validTo).toISOString() },
      ], ...overrides,
    };
  }
  async function send(principal, sequence, items) {
    return persistAgentDiscoveryEvidenceBatch({ dbPool: db, agent: principal,
      envelope: { sequence }, evidenceItems: items });
  }
  async function rows(table, workspaceId) {
    return (await db.query(`SELECT * FROM ${table} WHERE workspace_id=$1`, [workspaceId])).rows;
  }

  const discoveredFingerprint = "d".repeat(64);
  const legacyHost = "observation.example.test";
  const organization = "Fixture Devices, Incorporated";

  function unnamedObservation(sequence, fingerprintSha256 = discoveredFingerprint) {
    return observation("/etc/ssl/fixture.pem", {
      fingerprintSha256,
      observedAt: new Date(Date.now() - 30000 + sequence * 1000).toISOString(),
      metadata: [
        { name: "filePath", value: "/etc/ssl/fixture.pem" },
        { name: "subject", value: String.raw`O=Fixture Devices\, Incorporated` },
        { name: "issuer", value: "CN=Fixture Issuer" },
        { name: "notAfter", value: "2030-01-01T00:00:00Z" },
      ],
    });
  }

  async function seedLegacyDiscovery(principal) {
    const { workspaceId } = principal;
    await send(principal, 1, [unnamedObservation(1)]);
    const [[identity], [record], [token]] = await Promise.all([
      rows("certops_certificate_identities", workspaceId),
      rows("managed_certificates", workspaceId), rows("tokens", workspaceId),
    ]);
    await db.query("UPDATE certops_certificate_identities SET common_name=$2 WHERE id=$1", [identity.id, legacyHost]);
    await db.query("UPDATE managed_certificates SET common_name=$2,name=$2 WHERE id=$1", [record.id, legacyHost]);
    await db.query("UPDATE tokens SET name=$2::text,location=$2::text,domains=ARRAY[$2::text],notes=$3 WHERE id=$1", [
      token.id, legacyHost,
      "Imported by CertOps agent filesystem discovery. Fingerprint: " +
        discoveredFingerprint + ". Domains: " + legacyHost + ".",
    ]);
    return { identity, record, token };
  }

  it("updates the public label of a quota-retained observation without enrolling it", async () => {
    const principal = await agent(0);
    await send(principal, 1, [unnamedObservation(1)]);
    const [identity] = await rows("certops_certificate_identities", principal.workspaceId);
    await db.query("UPDATE certops_certificate_identities SET common_name=$2 WHERE id=$1", [identity.id, legacyHost]);
    await db.query("UPDATE certops_identity_detail_history SET certificate_details=certificate_details || $2::jsonb WHERE identity_id=$1",
      [identity.id, JSON.stringify({ commonName: legacyHost })]);
    await send(principal, 2, [unnamedObservation(2)]);
    const [after] = await rows("certops_certificate_identities", principal.workspaceId);
    assert.equal(after.common_name, organization);
    assert.equal(after.id, identity.id);
    assert.deepEqual(await rows("managed_certificates", principal.workspaceId), []);
    assert.deepEqual(await rows("tokens", principal.workspaceId), []);
  });

  it("refreshes a retired certificate's generated label without restarting its management", async () => {
    const principal = await agent(1);
    const { identity } = await seedLegacyDiscovery(principal);
    await retireCertificateIdentity({
      client: db, workspaceId: principal.workspaceId, identityId: identity.id,
      expectedFingerprintSha256: discoveredFingerprint, status: "revoked",
      reason: "Fixture operator retirement", actorUserId: userId,
    });
    await send(principal, 2, [unnamedObservation(2)]);
    const [after] = await rows("certops_certificate_identities", principal.workspaceId);
    assert.equal(after.lifecycle_status, "revoked");
    assert.equal(after.common_name, organization);
  });

  it("refreshes only generated fields of the same asset after its certificate renews", async () => {
    const principal = await agent(2);
    const { token } = await seedLegacyDiscovery(principal);
    await db.query("UPDATE tokens SET name=$2 WHERE id=$1", [token.id, "Operator's asset name"]);
    const renewed = "e".repeat(64);
    await send(principal, 2, [unnamedObservation(2, renewed)]);
    const [after] = await rows("tokens", principal.workspaceId);
    assert.equal(after.id, token.id);
    assert.equal(after.name, "Operator's asset name");
    assert.equal(after.location, null);
    assert.deepEqual(after.domains, []);
    assert.match(after.notes, new RegExp("Fingerprint: " + renewed));
    assert.doesNotMatch(after.notes, /Domains:/);
  });

  it("preserves operator notes and assets that share their source or belong to a user", async () => {
    for (const owner of ["notes", "shared", "user"]) {
      const principal = await agent(2);
      const { record, token } = await seedLegacyDiscovery(principal);
      if (owner === "notes") {
        await db.query("UPDATE tokens SET notes=$2 WHERE id=$1", [token.id, "Operator's notes"]);
      }
      if (owner === "shared") {
        await db.query(`INSERT INTO managed_certificates
          (workspace_id,source,source_ref,name,common_name,fingerprint_sha256,token_id,status)
          VALUES($1,'import',$2,'Second registration','Second registration',$3,$4,'active')`,
          [principal.workspaceId, randomUUID(), record.fingerprint_sha256, token.id]);
      }
      if (owner === "user") {
        await db.query("UPDATE tokens SET user_id=$2,created_by=$2 WHERE id=$1", [token.id, userId]);
      }
      await send(principal, 2, [unnamedObservation(2)]);
      const [after] = await rows("tokens", principal.workspaceId);
      assert.equal(after.id, token.id);
      assert.equal(after.name, owner === "notes" ? organization : legacyHost);
      assert.equal(after.location, owner === "notes" ? null : legacyHost);
      if (owner === "notes") assert.equal(after.notes, "Operator's notes");
      else assert.ok(after.notes.includes(legacyHost));
    }
  });


  it("retains a versioned topology attestation only on the current compatible IIS observation", async () => {
    const principal=await agent(1);
    const base=[{name:"locationKind",value:"iis_binding"},{name:"locationSlot",value:"Default Web Site:18450@0:0:0:0:0:0:0:1"},
      {name:"siteName",value:"Default Web Site"},{name:"port",value:18450},{name:"boundAddress",value:"::1"},
      {name:"storeLocation",value:"LocalMachine"},{name:"storeName",value:"My"},{name:"thumbprint",value:"AA".repeat(20)},
      {name:"keyPresent",value:true},{name:"certificatePem",value:pem}];
    const now=Date.now(), make=(metadata,offset=0)=>observation(null,{evidenceId:randomUUID(),observedAt:new Date(now+offset).toISOString(),metadata});
    await send(principal,1,[make(base,-3000)]);
    let found=await rows("certificate_instances",principal.workspaceId);assert.equal(found.length,1);
    assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"old agent must remain unproved");
    await send(principal,2,[make([...base,{name:"iisTopologyProof",value:"v1"}],-3000)]);
    found=await rows("certificate_instances",principal.workspaceId);assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"equal timestamps cannot transfer proof to another capture");
    await send(principal,3,[make([...base,{name:"iisTopologyProof",value:"v1"}],-2000)]);
    found=await rows("certificate_instances",principal.workspaceId);assert.equal(found.length,1,"equivalent IPv6 must preserve the native slot");
    assert.equal(found[0].public_metadata.iisTopologyProof,"v1");
    assert.equal(new Date(found[0].public_metadata.iisTopologyProofObservedAt).toISOString(),new Date(found[0].captured_at).toISOString());
    await send(principal,4,[make(base,-2000)]);
    found=await rows("certificate_instances",principal.workspaceId);assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"unproved observation at the same timestamp clears proof");
    await send(principal,5,[make([...base,{name:"iisTopologyProof",value:"v1"}],-1000)]);
    found=await rows("certificate_instances",principal.workspaceId);assert.equal(found[0].public_metadata.iisTopologyProof,"v1");
    await send(principal,6,[make(base)]);
    found=await rows("certificate_instances",principal.workspaceId);assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"newer unproved observation clears the proof");
    const late=make([...base,{name:"iisTopologyProof",value:"v1"}]);late.observedAt=new Date(Date.now()-30000).toISOString();
    await send(principal,7,[late]);
    found=await rows("certificate_instances",principal.workspaceId);
    assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"late proof must not certify the newer instance capture");
    const missingTimestamp=make([...base,{name:"iisTopologyProof",value:"v1"}]);missingTimestamp.observedAt=null;
    await send(principal,8,[missingTimestamp]);
    found=await rows("certificate_instances",principal.workspaceId);assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"server fallback timestamp cannot attest an agent proof");
    const bad=base.map(entry=>entry.name==="boundAddress"?{...entry,value:"::2"}:entry);
    await assert.rejects(()=>send(principal,9,[make(bad)]));
    const simultaneousAt=new Date().toISOString();
    const olderAgent=make(base);olderAgent.observedAt=simultaneousAt;
    const proofAgent=make([...base,{name:"iisTopologyProof",value:"v1"}]);proofAgent.observedAt=simultaneousAt;
    const concurrent=await Promise.allSettled([send(principal,9,[olderAgent]),send(principal,10,[proofAgent])]);
    found=await rows("certificate_instances",principal.workspaceId);
    if(concurrent.every(result=>result.status==="fulfilled"))assert.equal(found[0].public_metadata.iisTopologyProof,undefined,"same-timestamp concurrent old/new reports cannot transfer proof");
    else assert.equal(concurrent[1].status,"fulfilled","only the later sequence may win the race");
    const fresh=await agent(1), firstAt=new Date().toISOString(), firstOld=make(base), firstProof=make([...base,{name:"iisTopologyProof",value:"v1"}]);
    firstOld.observedAt=firstAt;firstProof.observedAt=firstAt;
    const inserts=await Promise.allSettled([send(fresh,1,[firstOld]),send(fresh,2,[firstProof])]);
    const freshInstances=await rows("certificate_instances",fresh.workspaceId);assert.equal(freshInstances.length,1);
    if(inserts.every(result=>result.status==="fulfilled"))assert.equal(freshInstances[0].public_metadata.iisTopologyProof,undefined,"concurrent first inserts cannot transfer equal-timestamp proof");
    else assert.equal(inserts[1].status,"fulfilled");
  });

  it("retains two locations and evidence without tokens or management, fences replays, and later enrolls the same identity", async () => {
    const principal = await agent();
    const one = observation("/etc/ssl/one.pem"), two = observation("/etc/ssl/two.pem");
    one.metadata.push({ name: "agentId", value: "spoofed-agent" });
    const accepted = await send(principal, 1, [one, two]);
    assert.equal(accepted.items.filter((item) => item.unmanaged && item.evidence).length, 2);
    const identities = await rows("certops_certificate_identities", principal.workspaceId);
    assert.equal(identities.length, 1);
    assert.equal((await rows("certops_slot_observations", principal.workspaceId)).length, 2);
    const evidence = await rows("certificate_evidence", principal.workspaceId);
    assert.equal(evidence.length, 2);
    assert.ok(evidence.every((item) => item.created_by_agent_id === principal.id && item.metadata.agentId === principal.agentId));
    const snapshot = (await rows("certops_identity_detail_history", principal.workspaceId))[0];
    assert.equal(snapshot.token_id, null);
    assert.equal(snapshot.token_details, null);
    assert.equal(snapshot.certificate_details.notBefore, new Date(certificate.validFrom).toISOString());
    assert.equal(snapshot.certificate_details.serialNumber, certificate.serialNumber);
    for (const table of ["tokens", "managed_certificates", "certops_management_periods"])
      assert.equal((await rows(table, principal.workspaceId)).length, 0, table);
    const capture = (await rows("certops_slot_observations", principal.workspaceId))
      .find((slot) => slot.source_ref.endsWith("/one.pem")).captured_at.toISOString();
    const replay = await send(principal, 2, [{ ...one, observedAt: new Date().toISOString() }]);
    assert.equal(replay.duplicateCount, 1);
    assert.equal(replay.items[0].unmanaged, true);
    assert.equal((await rows("certops_slot_observations", principal.workspaceId))
      .find((slot) => slot.source_ref.endsWith("/one.pem")).captured_at.toISOString(), capture);
    await assert.rejects(send(principal, 2, [two]), { code: "CERTOPS_AGENT_SEQUENCE_REGRESSION" });
    await db.query("UPDATE workspaces SET certops_managed_identity_limit=1 WHERE id=$1", [principal.workspaceId]);
    // Merely replaying old evidence cannot create a management period.
    assert.equal((await send(principal, 3, [one])).duplicateCount, 1);
    assert.equal((await rows("certops_management_periods", principal.workspaceId)).length, 0);
    const enrolled = await send(principal, 4, [observation("/etc/ssl/one.pem")]);
    assert.equal(enrolled.items[0].unmanaged, false);
    assert.equal((await rows("certops_certificate_identities", principal.workspaceId))[0].id, identities[0].id);
    await send(principal, 5, [observation("/etc/ssl/two.pem")]);
    assert.equal(await countActiveManagedCertificatesWithClient(db, principal.workspaceId), 1);
    const inventory = await listCertificateIdentities({ client: db, workspaceId: principal.workspaceId, includeDetails: true });
    assert.equal(inventory.items.length, 1);
    assert.equal(inventory.items[0].locations.length, 2, "adoption must not duplicate the old unmanaged slots");
  });

  it("retains unmanaged service bindings, blocks decommission, and preserves revoked lifecycle on rediscovery", async () => {
    const principal = await agent();
    const item = observation(null, { metadata: [
      { name: "locationKind", value: "iis_binding" },
      { name: "locationSlot", value: "Default Web Site:443#example.test" },
      { name: "siteName", value: "Default Web Site" },
      { name: "port", value: 443 },
      { name: "sniHost", value: "example.test" },
      { name: "certificatePem", value: pem },
      { name: "notAfter", value: new Date(certificate.validTo).toISOString() },
    ] });
    await send(principal, 1, [item]);
    const identityId = (await rows("certops_certificate_identities", principal.workspaceId))[0].id;
    await assert.rejects(retireCertificateIdentity({ client: db, workspaceId: principal.workspaceId,
      identityId, expectedFingerprintSha256: fingerprint, status: "decommissioned", reason: "Attempt", acknowledgeUncertainty: true, actorUserId: userId }),
    { code: "CERTOPS_CERTIFICATE_STILL_SERVING" });
    await retireCertificateIdentity({ client: db, workspaceId: principal.workspaceId,
      identityId, expectedFingerprintSha256: fingerprint, status: "revoked", reason: "Recorded revocation", actorUserId: userId });
    await send(principal, 2, [{ ...item, evidenceId: randomUUID() }]);
    assert.equal((await rows("certops_certificate_identities", principal.workspaceId))[0].lifecycle_status, "revoked");
  });

  it("keeps existing-source rotation admissible while over quota", async () => {
    const principal = await agent(1);
    await send(principal, 1, [observation("/etc/ssl/rotation.pem")]);
    await db.query("UPDATE workspaces SET certops_managed_identity_limit=0 WHERE id=$1", [principal.workspaceId]);
    const rotated = observation("/etc/ssl/rotation.pem", {
      fingerprintSha256: "b".repeat(64), metadata: [{ name: "filePath", value: "/etc/ssl/rotation.pem" }],
    });
    assert.equal((await send(principal, 2, [rotated])).items[0].unmanaged, false);
    assert.equal((await rows("managed_certificates", principal.workspaceId)).length, 1);
    assert.equal((await rows("certops_management_periods", principal.workspaceId)).length, 1);
  });

  it("persists unchanged and stopped-source observations while another transaction owns the quota lock", async () => {
    const principal = await agent(1);
    const first = await send(principal, 1, [observation("/etc/ssl/unchanged.pem")]);
    const managedCertificateId = first.items[0].managedCertificateId;
    const boundedPool = new Pool({ ...connection, database,
      options: "-c statement_timeout=2000" });
    const holder = await db.connect();
    async function withQuotaLock(sequence) {
      await holder.query("BEGIN");
      await holder.query("SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))", [principal.workspaceId]);
      try {
        return await persistAgentDiscoveryEvidenceBatch({ dbPool: boundedPool,
          agent: principal, envelope: { sequence },
          evidenceItems: [observation("/etc/ssl/unchanged.pem")] });
      } finally {
        await holder.query("ROLLBACK");
      }
    }
    try {
      assert.equal((await withQuotaLock(2)).items[0].managedCertificateId, managedCertificateId);
      const periodId = (await rows("certops_management_periods", principal.workspaceId))[0].id;
      await stopManagingSource({ client: db, workspaceId: principal.workspaceId,
        periodId, reason: "Stop management", actorUserId: userId });
      assert.equal((await withQuotaLock(3)).items[0].managedCertificateId, managedCertificateId);
      assert.ok((await rows("certops_management_periods", principal.workspaceId))[0].ended_at);
      assert.equal(await countActiveManagedCertificatesWithClient(db, principal.workspaceId), 0);
    } finally {
      holder.release();
      await boundedPool.end();
    }
  });

  it("admits concurrent agent locations and a manual import sharing one fingerprint at quota", async () => {
    const one = await agent(1), two = await agent(1, one.workspaceId);
    async function manualImport() {
      const client = await db.connect();
      try {
        await client.query("BEGIN");
        const result = await importPublicCertificates({ client, workspaceId: one.workspaceId,
          certificatePem: pem, source: "import", createdBy: userId });
        await client.query("COMMIT");
        return result;
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    }
    const result = await Promise.all([
      send(one, 1, [observation("/concurrent-one.pem")]),
      send(two, 1, [observation("/concurrent-two.pem")]),
      manualImport(),
    ]);
    assert.equal(result[0].items[0].unmanaged, false);
    assert.equal(result[1].items[0].unmanaged, false);
    assert.equal((await rows("certops_certificate_identities", one.workspaceId)).length, 1);
    assert.equal((await rows("certops_management_periods", one.workspaceId)).length, 3);
    assert.equal(await countActiveManagedCertificatesWithClient(db, one.workspaceId), 1);
  });

  it("does not deadlock token-first manual enrollment with an agent enriching the same certificate", async () => {
    const principal = await agent(1);
    await send(principal, 1, [observation("/shared-token.pem", { metadata: [
      { name: "filePath", value: "/shared-token.pem" },
      { name: "notAfter", value: new Date(certificate.validTo).toISOString() },
    ] })]);
    const tokenId = (await rows("managed_certificates", principal.workspaceId))[0].token_id;
    const applicationName = `agent_lock_order_${randomUUID()}`;
    const boundedPool = new Pool({ ...connection, database,
      application_name: applicationName, options: "-c statement_timeout=8000" });
    const manual = await db.connect();
    let pending;
    try {
      await manual.query("BEGIN");
      await manual.query("SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))", [principal.workspaceId]);
      await manual.query("SELECT id FROM tokens WHERE id=$1 FOR NO KEY UPDATE", [tokenId]);
      pending = persistAgentDiscoveryEvidenceBatch({ dbPool: boundedPool, agent: principal,
        envelope: { sequence: 2 }, evidenceItems: [observation("/shared-token.pem")] });
      // Attach rejection immediately while inspecting PostgreSQL's lock graph.
      const outcome = pending.then((value) => ({ value }), (error) => ({ error }));
      const blocker = (await manual.query("SELECT pg_backend_pid() pid")).rows[0].pid;
      let blocked = false;
      for (let attempt = 0; attempt < 300; attempt++) {
        blocked = (await db.query(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity
          WHERE application_name=$1 AND $2::int=ANY(pg_blocking_pids(pid))) blocked`, [applicationName, blocker])).rows[0].blocked;
        if (blocked) break;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      assert.ok(blocked, "the real agent transaction must reach the token lock");
      await importPublicCertificates({ client: manual, workspaceId: principal.workspaceId,
        certificatePem: pem, source: "import", tokenId, createdBy: userId });
      await manual.query("COMMIT");
      const finished = await outcome;
      assert.ok(!finished.error, `${finished.error?.code || ""}: ${finished.error?.detail || finished.error?.message || ""}`);
      assert.equal(finished.value.evidenceCount, 1);
      assert.equal((await rows("certops_management_periods", principal.workspaceId)).length, 2);
      assert.equal(await countActiveManagedCertificatesWithClient(db, principal.workspaceId), 1);
    } finally {
      await manual.query("ROLLBACK");
      if (pending) await pending.catch(() => {});
      manual.release();
      await boundedPool.end();
    }
  });

  it("rejects malformed and fingerprint-mismatched public material before burning sequence", async () => {
    const principal = await agent();
    await assert.rejects(send(principal, 1, [observation("/bad.pem", { fingerprintSha256: "c".repeat(64) })]),
      { code: "CERTOPS_AGENT_OBSERVATION_INVALID" });
    await assert.rejects(send(principal, 1, [observation("/bad.pem", { metadata: [
      { name: "filePath", value: "/bad.pem" }, { name: "certificatePem", value: "garbage" },
    ] })]));
    const row = (await db.query("SELECT last_sequence FROM certops_agents WHERE id=$1", [principal.id])).rows[0];
    assert.equal(Number(row.last_sequence), 0);
    assert.equal((await rows("certops_certificate_identities", principal.workspaceId)).length, 0);
  });

  it("preserves the latest revocation and last verified result across late or older-agent observations", async () => {
    const principal = await agent(1);
    const base = Date.now();
    const report = (verdict, offset) => {
      const item = observation("/etc/ssl/observed.pem");
      if (verdict) {
        item.metadata.push({ name: "observedRevocationVerdict", value: verdict });
        item.metadata.push({ name: "observedChainStatus", value: verdict === "unknown" ? "unknown" : "valid" });
        item.metadata.push({ name: "observedRevocationCheckedAt", value: new Date(base + offset).toISOString() });
        if (verdict !== "unknown") item.metadata.push({ name: "observedRevocationValidUntil", value: new Date(base + 3600000).toISOString() });
      }
      return item;
    };
    const result = async () => (await rows("certificate_instances", principal.workspaceId))[0].public_metadata.observedRevocation;
    await send(principal, 1, [report("good", -240000)]);
    assert.equal((await result()).verdict, "good");
    await send(principal, 2, [report("revoked", -180000)]);
    assert.equal((await result()).verdict, "revoked");
    const listed = await listManagedCertificates({ workspaceId: principal.workspaceId, client: db });
    assert.equal(listed.items[0].observedRevocation.verdict, "revoked", "certificate list exposes the independent observed verdict");
    const grouped = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db });
    assert.equal(grouped.items[0].observedRevocation.verdict, "revoked", "grouped inventory exposes agent verification");
    await send(principal, 3, [report("good", -300000)]);
    assert.equal((await result()).verdict, "revoked", "a late good result must not erase revocation");
    await send(principal, 4, [report("unknown", -120000)]);
    assert.equal((await result()).verdict, "unknown");
    assert.equal((await result()).lastVerified.verdict, "revoked");
    await send(principal, 5, [report(null, 0)]);
    assert.equal((await result()).lastVerified.verdict, "revoked", "older agents must not erase verification history");
    const evidence = await rows("certificate_evidence", principal.workspaceId);
    assert.equal(evidence.length, 5, "each distinct observation remains available for audit");
    assert.deepEqual(evidence.map((entry) => entry.metadata.observedRevocationVerdict).filter(Boolean).sort(),
      ["good", "good", "revoked", "unknown"]);
    assert.ok(evidence.every((entry) => entry.created_by_agent_id === principal.id));
  });

  it("replaces a prior good result when policy is removed or disabled, while preserving history", async () => {
    for (const limit of [0, 1]) {
      const principal = await agent(limit);
      const base = Date.now();
      const report = (state, offset = -60000, revision = null) => {
        const item = observation(`/etc/ssl/policy-${limit}.pem`);
        if (revision !== null) item.metadata.push({ name: "observedRevocationRevision", value: String(revision) });
        if (["good", "revoked"].includes(state)) item.metadata.push(
          { name: "observedRevocationVerdict", value: state },
          { name: "observedChainStatus", value: "valid" },
          { name: "observedRevocationCheckedAt", value: new Date(base + offset).toISOString() },
          { name: "observedRevocationValidUntil", value: new Date(base + 3600000).toISOString() },
        );
        else item.metadata.push({ name: "observedRevocationState", value: state });
        return item;
      };
      const result = async () => limit
        ? (await rows("certificate_instances", principal.workspaceId))[0].public_metadata.observedRevocation
        : (await rows("certops_slot_observations", principal.workspaceId))[0].observed_revocation;
      await send(principal, 1, [report("good", 240000, 10)]);
      await send(principal, 2, [report("not_configured", -240000, 11)]);
      assert.equal((await result()).verdict, "not_configured");
      assert.equal((await result()).checkedAt, null);
      assert.equal((await result()).lastVerified.verdict, "good");
      await send(principal, 3, [report("disabled", -240000, 12)]);
      assert.equal((await result()).verdict, "disabled");
      assert.equal((await result()).checkedAt, null);
      assert.equal((await result()).lastVerified.verdict, "good");
      await send(principal, 4, [report("good", 240000, 10)]);
      assert.equal((await result()).verdict, "disabled", "late good evidence must not override the policy state despite clock skew");
      await send(principal, 5, [report("good", 240000)]);
      assert.equal((await result()).verdict, "disabled", "revisionless old agents cannot clear the fence");
      await send(principal, 6, [report("revoked", -240000, 13)]);
      assert.equal((await result()).verdict, "revoked");
      await send(principal, 7, [report("disabled", -240000, 1)]);
      assert.equal((await result()).verdict, "disabled");
      assert.equal((await result()).lastVerified.verdict, "revoked", "policy changes preserve the last verified revocation");
      assert.equal((await result()).revision, 13, "a reset allocator must not weaken the fence");
      await send(principal, 8, [report("good", 240000, 10)]);
      assert.equal((await result()).verdict, "disabled", "old good stays fenced after allocator reset");
      const grouped = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db, canReadTopology: false });
      assert.equal(grouped.items[0].observedRevocation.verdict, "disabled");
    }
  });

  it("fails closed on malformed observations and accepts revisionless revocations", async () => {
    for (const limit of [0, 1]) {
      const principal = await agent(limit);
      const now = Date.now();
      const item = (entries) => {
        const value = observation(`/etc/ssl/invalid-${limit}.pem`);
        value.metadata.push(...entries.map(([name, value]) => ({ name, value })));
        return value;
      };
      const check = (verdict, offset = -1000, revision = null) => item([
        ["observedRevocationVerdict", verdict], ["observedChainStatus", "valid"],
        ["observedRevocationCheckedAt", new Date(now + offset).toISOString()],
        ["observedRevocationValidUntil", new Date(now + 3600000).toISOString()],
        ...(revision === null ? [] : [["observedRevocationRevision", revision]]),
      ]);
      const result = async () => limit
        ? (await rows("certificate_instances", principal.workspaceId))[0].public_metadata.observedRevocation
        : (await rows("certops_slot_observations", principal.workspaceId))[0].observed_revocation;
      await send(principal, 1, [item([["observedRevocationState", "disabled"]])]);
      await send(principal, 2, [check("revoked")]);
      assert.equal((await result()).verdict, "revoked");
      await send(principal, 3, [item([["observedRevocationState", "disabled"]])]);
      await send(principal, 4, [check("issuer_revoked")]);
      assert.equal((await result()).verdict, "issuer_revoked");
      await send(principal, 5, [check("good", -1000, "50")]);
      await send(principal, 6, [check("good", -1000, "broken")]);
      assert.equal((await result()).verdict, "invalid_observation");
      assert.equal((await result()).checkedAt, null);
      assert.equal((await result()).revision, 50);
      assert.equal((await result()).lastVerified.verdict, "good");
      await send(principal, 7, [check("good", -1000, "49")]);
      assert.equal((await result()).verdict, "invalid_observation");
      await send(principal, 8, [check("revoked", -1000, "51")]);
      await send(principal, 9, [check("good", 600000, "52")]);
      assert.equal((await result()).verdict, "invalid_observation");
      assert.equal((await result()).checkedAt, null);
      assert.equal((await result()).lastVerified.verdict, "revoked");
      assert.equal((await result()).revision, 52);
    }
  });

  it("preserves verified revocation until a fresh good result arrives", async () => {
    for (const { limit, verdict } of [{ limit: 0, verdict: "issuer_revoked" }, { limit: 1, verdict: "revoked" }]) {
      const principal = await agent(limit);
      const now = Date.now();
      function report(revision, result, checkedOffset, validOffset) {
        const item = observation("/etc/ssl/freshness.pem");
        item.metadata.push({ name: "observedRevocationRevision", value: String(revision) });
        if (result === "disabled") {
          item.metadata.push({ name: "observedRevocationState", value: result });
        } else {
          item.metadata.push(
            { name: "observedRevocationVerdict", value: result },
            { name: "observedChainStatus", value: "valid" },
            { name: "observedRevocationCheckedAt", value: new Date(now + checkedOffset).toISOString() },
            { name: "observedRevocationValidUntil", value: new Date(now + validOffset).toISOString() },
          );
        }
        return item;
      }
      const current = async () => limit
        ? (await rows("certificate_instances", principal.workspaceId))[0].public_metadata.observedRevocation
        : (await rows("certops_slot_observations", principal.workspaceId))[0].observed_revocation;
      const compromised = () => isObservedCertificateCompromised(db, principal.workspaceId, fingerprint);

      await send(principal, 1, [report(1, verdict, -300000, 3600000)]);
      await send(principal, 2, [report(2, "good", -120000, -60000)]);
      assert.equal((await current()).verdict, verdict, "expired reports must preserve the last verified revocation");
      assert.equal(await compromised(), true);

      await send(principal, 3, [report(3, "disabled")]);
      await send(principal, 4, [report(4, "good", 60000, 3600000)]);
      assert.equal((await current()).lastVerified.verdict, verdict, "future reports must preserve the last verified revocation");
      assert.equal(await compromised(), true);

      await send(principal, 5, [report(5, "good", -30000, 3600000)]);
      assert.equal((await current()).verdict, "good");
      assert.equal(await compromised(), false);
    }
  });

  it("retains unmanaged agent revocation and exposes it without topology access", async () => {
    const principal = await agent();
    const now = Date.now();
    const report = (verdict, offset) => {
      const item = observation("/etc/ssl/unmanaged.pem");
      if (verdict) item.metadata.push(
        { name: "observedRevocationVerdict", value: verdict },
        { name: "observedChainStatus", value: verdict === "unknown" ? "unknown" : "valid" },
        { name: "observedRevocationCheckedAt", value: new Date(now + offset).toISOString() },
        ...(verdict === "unknown" ? [] : [{ name: "observedRevocationValidUntil", value: new Date(now + 3600000).toISOString() }]),
      );
      return item;
    };
    await send(principal, 1, [report("revoked", -180000)]);
    await send(principal, 2, [report("good", -240000)]);
    await send(principal, 3, [report("unknown", -120000)]);
    await send(principal, 4, [report(null, 0)]);
    const slot = (await rows("certops_slot_observations", principal.workspaceId))[0];
    assert.equal(slot.observed_revocation.verdict, "unknown");
    assert.equal(slot.observed_revocation.lastVerified.verdict, "revoked");
    const result = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db, canReadTopology: false });
    assert.equal(result.items[0].managed, false);
    assert.equal(result.items[0].revocationObservable, true);
    assert.equal(result.items[0].observedRevocation.lastVerified.verdict, "revoked");
  });

  it("does not hide an unchecked or revoked location behind a good location", async () => {
    const principal = await agent(1);
    const base = Date.now();
    const report = (file, verdict, offset) => {
      const item = observation(file);
      if (verdict) item.metadata.push(
        { name: "observedRevocationVerdict", value: verdict },
        { name: "observedChainStatus", value: "valid" },
        { name: "observedRevocationCheckedAt", value: new Date(base + offset).toISOString() },
        { name: "observedRevocationValidUntil", value: new Date(base + 3600000).toISOString() },
      );
      return item;
    };
    await send(principal, 1, [report("/first.pem", "good", -180000), report("/second.pem", null, 0)]);
    let grouped = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db });
    assert.equal(grouped.items[0].revocationObservable, true);
    assert.equal(grouped.items[0].observedRevocation, null);
    await send(principal, 2, [report("/second.pem", "revoked", -120000)]);
    grouped = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db });
    assert.equal(grouped.items[0].observedRevocation.verdict, "revoked");
  });

  it("projects a revoked issuing CA by exact fingerprint and retains it after an unavailable check", async () => {
    const principal = await agent(0);
    const issuerFingerprint = "a".repeat(64);
    await db.query(`INSERT INTO certops_certificate_identities(workspace_id,fingerprint_sha256,common_name)
      VALUES($1,$2,'Synthetic issuing CA')`, [principal.workspaceId, issuerFingerprint]);
    const base = Date.now();
    const report = (verdict, offset) => {
      const item = observation("/etc/ssl/issuer-revocation.pem");
      item.metadata.push(
        { name: "observedRevocationVerdict", value: verdict },
        { name: "observedChainStatus", value: verdict === "unknown" ? "unknown" : "valid" },
        { name: "observedRevocationCheckedAt", value: new Date(base + offset).toISOString() },
      );
      if (verdict !== "unknown") item.metadata.push(
        { name: "observedRevocationValidUntil", value: new Date(base + 3600000).toISOString() },
        { name: "observedRevokedIssuerFingerprintSha256", value: issuerFingerprint },
      );
      return item;
    };
    await send(principal, 1, [report("issuer_revoked", -60000)]);
    let listed = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db });
    const issuer = listed.items.find(item => item.fingerprintSha256 === issuerFingerprint);
    assert.equal(issuer.observedRevocation.verdict, "revoked");
    assert.equal(issuer.observedRevocation.derivedFromIssuerChain, true);
    assert.equal(issuer.lifecycleStatus, "active");
    assert.equal(listed.items.find(item => item.fingerprintSha256 === fingerprint).observedRevocation.verdict, "issuer_revoked");
    await send(principal, 2, [report("unknown", -1000)]);
    listed = await listCertificateIdentities({ workspaceId: principal.workspaceId, client: db });
    assert.equal(listed.items.find(item => item.fingerprintSha256 === issuerFingerprint).observedRevocation.lastVerified.verdict, "revoked");
  });

  it("rolls back the sequence and retained observations on non-admission database failures", async () => {
    const principal = await agent();
    await db.query(`CREATE FUNCTION reject_unmanaged_evidence() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'Evidence insert failed' USING ERRCODE='P0001', DETAIL='NOT_A_QUOTA_ERROR'; END $$;
      CREATE TRIGGER reject_unmanaged_evidence BEFORE INSERT ON certificate_evidence
      FOR EACH ROW EXECUTE FUNCTION reject_unmanaged_evidence()`);
    try {
      await assert.rejects(send(principal, 1, [observation("/failure.pem")]),
        (error) => error.code === "P0001" && error.detail === "NOT_A_QUOTA_ERROR");
    } finally {
      await db.query("DROP TRIGGER reject_unmanaged_evidence ON certificate_evidence; DROP FUNCTION reject_unmanaged_evidence()");
    }
    assert.equal(Number((await db.query("SELECT last_sequence FROM certops_agents WHERE id=$1", [principal.id])).rows[0].last_sequence), 0);
    for (const table of ["certops_certificate_identities", "certops_slot_observations", "certificate_evidence", "tokens"])
      assert.equal((await rows(table, principal.workspaceId)).length, 0, table);
  });
});
