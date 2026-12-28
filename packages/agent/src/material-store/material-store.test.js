"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const crypto = require("node:crypto");
const { createVaultStore, writeProtectedJson, protectDirectory, validateBundle } = require("./index");
const { applyRestrictivePermissions } = require("../platform");
const { computeCertificateFingerprint, parseDnsSans } = require("../verify");
const { publicationSession, withPublicationSession, withMaterialLock } = require("./lifecycle");
const {executeMaterialCleanup}=require("./cleanup");

function cleanupOptions(f,tokenFile=f.stores.customer.tokenFile){
  // Deliberately reviewed zero-age retention for disposable test objects;
  // production defaults remain 30 days and cleanup disabled.
  f.scope.cleanup={softDelete:true,minimumSeconds:0,profileRevision:1,tokenFile};
  return {job:{jobId:crypto.randomUUID(),workspaceId:f.intent.workspaceId,mode:"real",materialCleanup:{...f.intent,type:"vault-kv2-soft-delete",cleanupId:crypto.randomUUID(),
    managementPeriodId:crypto.randomUUID(),profileRevision:1,providerVersion:1,policyRevision:1,scopeHash:"a".repeat(64),expiresAt:new Date(Date.now()+3600000).toISOString(),
    retentionPolicy:{minimumSeconds:0,minimumVersions:2,rollbackSeconds:0,cleanupEnabled:true,reportOnly:false,requiresApproval:true}}},stores:f.stores,stateDir:path.join(f.directory,"cleanup-state"),checkLease:async()=>{},fixtureLoopbackHttp:true};
}

function fixture(t, address) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-vault-test-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const tokenFile = path.join(directory, "token");
  fs.writeFileSync(tokenFile, "isolated-vault-fixture-only", { mode: 0o600 });
  applyRestrictivePermissions(tokenFile);
  const cert = fs.readFileSync(path.join(__dirname, "../verify/fixtures/leaf.crt.pem"), "utf8");
  const key = fs.readFileSync(path.join(__dirname, "../verify/fixtures/leaf.key.pem"), "utf8");
  const x509 = new crypto.X509Certificate(cert);
  const intent = { workspaceId: crypto.randomUUID(), groupId: crypto.randomUUID(), materialVersionId: crypto.randomUUID(), materialStoreRef: "customer" };
  const bundle = { schemaVersion: 1, workspaceId: intent.workspaceId, groupId: intent.groupId,
    materialVersionId: intent.materialVersionId, certificatePem: cert, privateKeyPem: key,
    fingerprintSha256: computeCertificateFingerprint(cert), sans: parseDnsSans(x509.subjectAltName) };
  const scope = { workspaceId: intent.workspaceId, prefix: `${intent.workspaceId}/${intent.groupId}`,
    sans: bundle.sans, keyAlgorithm: x509.publicKey.asymmetricKeyType };
  // Concurrent Windows ACL checks can delay the loopback fixture beyond 500ms.
  // These tests assert protocol outcomes, not a sub-second transport deadline.
  const stores = { customer: { address, mount: "secret", tokenFile, timeoutMs: 10000,
    groups: { [intent.groupId]: scope } } };
  return { intent, bundle, scope, stores, directory };
}

async function verifyPublicationResponse(t, droppedResponse) {
  let stored;
  let posts = 0;
  let gets = 0;
  const server = http.createServer((req, res) => {
    if (req.method === "POST") {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        posts++;
        const parsed = JSON.parse(body);
        assert.equal(parsed.options.cas, 0);
        assert.equal(stored, undefined, "reconciliation must not repeat the write");
        stored = parsed.data;
        if (droppedResponse) req.socket.destroy();
        else res.writeHead(204).end();
      });
    } else {
      gets++;
      assert.equal(new URL(req.url, "http://fixture").searchParams.get("version"), "1");
      if (!stored) { res.writeHead(404).end(); return; }
      res.end(JSON.stringify({ data: { data: stored, metadata: { version: 1, deletion_time: "", destroyed: false } } }));
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const f = fixture(t, `http://127.0.0.1:${server.address().port}`);
  const client = createVaultStore(f.stores, f.intent, { fixtureLoopbackHttp: true });
  const receipt = await client.publish(f.bundle);
  assert.equal(receipt.providerVersion, 1);
  assert.equal(JSON.stringify(receipt).includes("PRIVATE KEY"), false);
  assert.deepEqual(await client.publish(f.bundle), receipt);
  assert.deepEqual(await client.publish(f.bundle), receipt);
  assert.deepEqual(await client.fetch(1), f.bundle);
  await assert.rejects(client.fetch(undefined), { code: "material_provider_version_invalid" });
  assert.equal(posts, 1);
  assert.equal(gets, 5);
}
test("CAS=0 publication reconciles lost response and pins version 1", t => verifyPublicationResponse(t, true));
test("CAS=0 publication reconciles empty response and pins version 1", t => verifyPublicationResponse(t, false));

test("local authority rejects cross-customer, arbitrary aliases and HTTP", (t) => {
  const f = fixture(t, "http://127.0.0.1:58200");
  assert.throws(() => createVaultStore(f.stores, f.intent), { code: "material_store_config_invalid" });
  assert.throws(() => createVaultStore(f.stores, { ...f.intent, workspaceId: crypto.randomUUID() }, { fixtureLoopbackHttp: true }), { code: "material_scope_denied" });
  assert.throws(() => createVaultStore(f.stores, { ...f.intent, materialStoreRef: "https://attacker" }), { code: "material_intent_invalid" });
  assert.throws(() => validateBundle({ ...f.bundle, privateKeyPem: "bad" }, f.intent, f.scope), { code: "material_bundle_invalid" });
  assert.throws(() => validateBundle({ ...f.bundle, sans: ["*.unapproved.test"] }, f.intent, f.scope), { code: "material_bundle_invalid" });
  assert.throws(() => validateBundle({ ...f.bundle, unknownSecret: "canary" }, f.intent, f.scope), { code: "material_bundle_invalid" });
  const file = path.join(f.directory, "protected", "bundle.json");
  protectDirectory(path.dirname(file));
  writeProtectedJson(file, f.bundle);
  assert.equal(fs.readFileSync(file, "utf8").includes("PRIVATE KEY"), true);
});

// skip-reason: prerequisite — requires the isolated real Vault fixture on loopback port 58200.
test("real isolated Vault KV v2: pinned publication and idempotent CAS", { skip: process.env.TT_WILDCARD_VAULT_REAL !== "1" }, async (t) => {
  const f = fixture(t, "http://127.0.0.1:58200");
  f.stores.customer.timeoutMs = 5000;
  const client = createVaultStore(f.stores, f.intent, { fixtureLoopbackHttp: true });
  const first = await client.publish(f.bundle);
  assert.deepEqual(await client.publish(f.bundle), first);
  assert.deepEqual(await client.fetch(1), f.bundle);
  await assert.rejects(client.fetch(2), { code: "material_version_unavailable" });
  // Customer retention controls are authoritative. Distinct material objects
  // survive independently; deleted/destroyed historical bytes never fall back
  // to a newer version or get silently recreated by a consumer.
  const nextIntent = { ...f.intent, materialVersionId: crypto.randomUUID() };
  const nextBundle = { ...f.bundle, materialVersionId: nextIntent.materialVersionId };
  const next = createVaultStore(f.stores, nextIntent, { fixtureLoopbackHttp: true });
  await next.publish(nextBundle);
  const retainedPath = `${f.scope.prefix}/bundles/${f.intent.materialVersionId}`;
  async function retention(action) {
    const response = await fetch(`http://127.0.0.1:58200/v1/secret/${action}/${retainedPath}`, {
      method: "POST", headers: { "X-Vault-Token": "isolated-vault-fixture-only", "Content-Type": "application/json" },
      body: JSON.stringify({ versions: [1] }),
    });
    assert.equal(response.status, 204);
  }
  const cleanup=cleanupOptions(f);assert.equal((await executeMaterialCleanup(cleanup)).status,"succeeded");
  assert.equal((await executeMaterialCleanup(cleanup)).status,"succeeded","Fresh metadata makes exact-intent retry idempotent");
  await assert.rejects(client.fetch(1), { code: "material_version_unavailable" });
  assert.deepEqual(await next.fetch(1), nextBundle);
  await retention("undelete");
  assert.deepEqual(await client.fetch(1), f.bundle);
  await retention("destroy");
  await assert.rejects(client.fetch(1), { code: "material_version_unavailable" });
  await assert.rejects(client.publish(f.bundle));
  assert.deepEqual(await next.fetch(1), nextBundle);
});

test("CAS conflict never adopts unrelated existing bytes or returns Vault errors", async (t) => {
  const server=http.createServer((req,res)=>{res.writeHead(req.method==="POST"?400:404).end("customer-secret-canary");});
  await new Promise(r=>server.listen(0,"127.0.0.1",r));t.after(()=>new Promise(r=>server.close(r)));
  const f=fixture(t,`http://127.0.0.1:${server.address().port}`);
  await assert.rejects(createVaultStore(f.stores,f.intent,{fixtureLoopbackHttp:true}).publish(f.bundle),e=>e.code==="material_cas_conflict"&&!e.message.includes("canary"));
});

test("a definitive KV v2 write denial clears the attempt before a permitted retry", async t => {
  let rejectWrite = true;
  let stored;
  let posts = 0;
  const server = http.createServer((req, res) => {
    if (req.method === "GET") {
      assert.equal(new URL(req.url, "http://fixture").search, "?version=1");
      if (!stored) return res.writeHead(404).end();
      return res.end(JSON.stringify({ data: { data: stored, metadata: { version: 1 } } }));
    }
    assert.equal(req.method, "POST");
    let body = "";
    req.on("data", chunk => { body += chunk; });
    req.on("end", () => {
      posts++;
      const publication = JSON.parse(body);
      assert.equal(publication.options.cas, 0);
      if (rejectWrite) return res.writeHead(403).end();
      stored = publication.data;
      res.end(JSON.stringify({ data: { version: 1 } }));
    });
  });
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => server.close(resolve)));
  const f = fixture(t, `http://127.0.0.1:${server.address().port}`);
  const client = createVaultStore(f.stores, f.intent, { fixtureLoopbackHttp: true });
  let writeAttempted = false;
  const options = () => ({
    writeAttempted,
    beforeWrite: () => { writeAttempted = true; },
    writeRejected: () => { writeAttempted = false; },
  });
  await assert.rejects(client.publish(f.bundle, options()), { code: "material_auth_denied" });
  assert.equal(writeAttempted, false);
  assert.equal(posts, 1);
  rejectWrite = false;
  assert.equal((await client.publish(f.bundle, options())).providerVersion, 1);
  assert.equal(writeAttempted, true);
  assert.equal(posts, 2);
  assert.deepEqual(await client.fetch(1), f.bundle);
});

// skip-reason: prerequisite — requires the isolated real Vault fixture and its synthetic root token.
test("real Vault ACL separates issuer, consumer, scanner and customer prefixes", { skip: process.env.TT_WILDCARD_VAULT_REAL !== "1" }, async (t) => {
  const f=fixture(t,"http://127.0.0.1:58200");f.stores.customer.timeoutMs=5000;
  const root="isolated-vault-fixture-only",base="http://127.0.0.1:58200/v1";
  async function api(url,token,method="GET",body) {
    return fetch(base+url,{method,headers:{"X-Vault-Token":token,"Content-Type":"application/json"},...(body?{body:JSON.stringify(body)}:{})});
  }
  async function token(role,capabilities) {
    const name=`wildcard-${role}-${crypto.randomUUID()}`;
    const created=await api(`/sys/policies/acl/${name}`,root,"PUT",{policy:`path "secret/data/${f.scope.prefix}/bundles/*" { capabilities = ${JSON.stringify(capabilities)} }`});
    assert.equal(created.status,204);
    const issued=await api("/auth/token/create",root,"POST",{policies:[name],no_default_policy:true,ttl:"2m"});assert.equal(issued.status,200);
    const secret=(await issued.json()).auth.client_token;
    t.after(async()=>{await api("/auth/token/revoke",root,"POST",{token:secret});await api(`/sys/policies/acl/${name}`,root,"DELETE");});
    return secret;
  }
  const issuer=await token("issuer",["create","read"]);
  const consumer=await token("consumer",["read"]);
  const scanner=await token("scanner",["deny"]);
  fs.writeFileSync(f.stores.customer.tokenFile,issuer);
  const store=createVaultStore(f.stores,f.intent,{fixtureLoopbackHttp:true});
  await store.publish(f.bundle);await store.publish(f.bundle);
  fs.writeFileSync(f.stores.customer.tokenFile,consumer);
  assert.deepEqual(await store.fetch(1),f.bundle);
  const object=`/secret/data/${f.scope.prefix}/bundles/${f.intent.materialVersionId}`;
  assert.equal((await api(object,consumer,"POST",{options:{cas:1},data:{}})).status,403);
  assert.equal((await api(`/secret/data/${crypto.randomUUID()}/other/bundles/${f.intent.materialVersionId}`,consumer)).status,403);
  assert.equal((await api(object,scanner)).status,403);
  const cleanupName=`wildcard-cleanup-${crypto.randomUUID()}`;
  assert.equal((await api(`/sys/policies/acl/${cleanupName}`,root,"PUT",{policy:`path "secret/metadata/${f.scope.prefix}/bundles/*" { capabilities = ["read"] }\npath "secret/delete/${f.scope.prefix}/bundles/*" { capabilities = ["update"] }`})).status,204);
  const created=await api("/auth/token/create",root,"POST",{policies:[cleanupName],no_default_policy:true,ttl:"2m"});assert.equal(created.status,200);
  const cleanupToken=(await created.json()).auth.client_token;
  t.after(async()=>{await api("/auth/token/revoke",root,"POST",{token:cleanupToken});await api(`/sys/policies/acl/${cleanupName}`,root,"DELETE");});
  const cleanupTokenFile=path.join(f.directory,"cleanup-token");fs.writeFileSync(cleanupTokenFile,cleanupToken,{mode:0o600});applyRestrictivePermissions(cleanupTokenFile);
  assert.equal((await api(object,cleanupToken)).status,403,"Cleanup credentials cannot read private material");
  assert.equal((await api(`/secret/metadata/${f.scope.prefix}/bundles/${f.intent.materialVersionId}`,cleanupToken,"DELETE")).status,403);
  assert.equal((await api(`/secret/destroy/${f.scope.prefix}/bundles/${f.intent.materialVersionId}`,cleanupToken,"POST",{versions:[1]})).status,403);
  assert.equal((await api(`/secret/delete/${crypto.randomUUID()}/other/bundles/${f.intent.materialVersionId}`,cleanupToken,"POST",{versions:[1]})).status,403);
  assert.equal((await executeMaterialCleanup(cleanupOptions(f,cleanupTokenFile))).status,"succeeded");
  assert.equal((await api(object,consumer)).status,404);
});

test("checkpoint without validated material exposes uncertainty and never permits a new order", async (t) => {
  const server=http.createServer((req,res)=>{assert.equal(req.method,"GET");res.writeHead(404).end();});
  // Synchronous Windows ACL work between recoveries may exceed Node's 5s
  // server idle timeout. Keep this protocol fixture's socket valid; production
  // transport failures must still fence issuance and are tested separately.
  server.keepAliveTimeout = 60000;
  await new Promise(r=>server.listen(0,"127.0.0.1",r));t.after(()=>new Promise(r=>server.close(r)));
  const f=fixture(t,`http://127.0.0.1:${server.address().port}`);
  Object.assign(f.scope,{issuerAgentId:"issuer",issuanceProfileRef:"profile",profileRevision:1,caEndpoint:"https://ca.test/dir",dnsProvider:"test",dnsZone:"example.com"});
  const job={workspaceId:f.intent.workspaceId,agentId:"issuer",jobId:crypto.randomUUID(),publication:{...f.intent,type:"vault-kv2",issuanceProfileRef:"profile",profileRevision:1},sans:f.bundle.sans,keyAlgorithm:f.scope.keyAlgorithm,caEndpoint:f.scope.caEndpoint,dnsProvider:f.scope.dnsProvider,dnsZone:f.scope.dnsZone};
  const session=()=>publicationSession({job,stores:f.stores,stateDir:f.directory,keysDir:path.join(f.directory,"custom-custody"),fixtureLoopbackHttp:true});
  assert.equal(await session().recover(async()=>{}),null);session().start();
  await assert.rejects(session().recover(async()=>{}),{code:"material_issuance_uncertain"});
});

test("local binding lock excludes concurrent deployment and releases after failure", async (t) => {
  const f=fixture(t,"https://vault.test");const locks=path.join(f.directory,"locks");
  await withMaterialLock(locks,"binding",async()=>{
    await assert.rejects(withMaterialLock(locks,"binding",async()=>{}),{code:"material_binding_locked"});
  });
  await assert.rejects(withMaterialLock(locks,"binding",async()=>{throw new Error("fixture");}),/fixture/);
  assert.equal(await withMaterialLock(locks,"binding",async()=>"released"),"released");
});

test("a publication contender acquires the group lock before reading custody", async (t) => {
  const f = fixture(t, "https://vault.test");
  const { workspaceId, groupId } = f.intent;
  const options = {
    job: { workspaceId, publication: { groupId } },
    stateDir: f.directory,
    // Deliberately invalid: a contender that opens a session early returns
    // this path error before ever seeing the active publication lock.
    keysDir: "not-absolute",
  };
  const enter = () => withPublicationSession(options, () => assert.fail("unexpected session"));
  await withMaterialLock(path.join(f.directory, "material-locks"), `issuer:${workspaceId}:${groupId}`, async () => {
    await assert.rejects(enter, { code: "material_binding_locked" });
  });
  await assert.rejects(enter, { code: "material_local_path_invalid" });
});

async function verifyIssuerRecovery(t, provider) {
  let stored, loseReadback = true, missingVersion = false, posts = 0;
  const server=http.createServer((req,res)=>{
    if(req.method==="POST") {
      let body="";req.on("data",chunk=>{body+=chunk;});req.on("end",()=>{
        posts++;
        if(stored) {res.writeHead(400).end();return;}
        const publication = JSON.parse(body);
        assert.equal(publication.options.cas, 0);
        stored = publication.data;
        req.socket.destroy();
      });
    } else {
      assert.equal(new URL(req.url, "http://fixture").search, "?version=1");
      if (!stored || missingVersion) res.writeHead(404).end();
      else if (loseReadback) req.socket.destroy();
      else res.end(JSON.stringify({data:{data:stored,metadata:{version:1,deletion_time:"",destroyed:false}}}));
    }
  });
  await new Promise(r=>server.listen(0,"127.0.0.1",r));t.after(()=>new Promise(r=>server.close(r)));
  const f=fixture(t,`http://127.0.0.1:${server.address().port}`);
  f.stores.customer.provider = provider;
  Object.assign(f.scope,{issuerAgentId:"issuer",issuanceProfileRef:"profile",profileRevision:1,caEndpoint:"https://ca.test/dir",dnsProvider:"test",dnsZone:"example.com"});
  const job={workspaceId:f.intent.workspaceId,agentId:"issuer",jobId:crypto.randomUUID(),certificateId:crypto.randomUUID(),
    publication:{...f.intent,type:provider,issuanceProfileRef:"profile",profileRevision:1},sans:f.bundle.sans,
    keyAlgorithm:f.scope.keyAlgorithm,caEndpoint:f.scope.caEndpoint,dnsProvider:f.scope.dnsProvider,dnsZone:f.scope.dnsZone};
  const keysDir=path.join(f.directory,"issuer-custody-custom");
  const canonical=path.join(keysDir,`${job.certificateId}.key.pem`);
  const originalRotation = path.join(keysDir, `.${job.certificateId}.key.pem.staging-1234-000000000001`);
  const otherRotation = path.join(keysDir, `.${job.certificateId}.key.pem.staging-1234-000000000002`);
  const {writeProtectedFile,readProtectedFile}=require("./index");
  const {generateCsr}=require("../keys");
  const oldKey=crypto.generateKeyPairSync("rsa",{modulusLength:2048}).privateKey.export({type:"pkcs8",format:"pem"});
  writeProtectedFile(canonical,oldKey);
  writeProtectedFile(originalRotation, f.bundle.privateKeyPem);
  writeProtectedFile(otherRotation, f.bundle.privateKeyPem);
  // A control-plane-looking path is never consulted for local custody.
  job.keysDir=path.join(f.directory,"unauthorized");
  const session=()=>publicationSession({job,stores:f.stores,stateDir:f.directory,keysDir,fixtureLoopbackHttp:true});
  session().stage(f.bundle.certificatePem,f.bundle.privateKeyPem,f.bundle.fingerprintSha256,true,originalRotation);
  const bundleFile = path.join(session().directory, "bundle.json");
  if (provider === "openbao-kv2") {
    // Recovery cannot discard a sole key copy if the crash preceded durable
    // bundle staging and no exact bundle can be read from the provider.
    const savedBundle = `${bundleFile}.fixture`;
    fs.renameSync(bundleFile, savedBundle);
    await assert.rejects(session().recover(async () => {}), { code: "material_issuance_uncertain" });
    assert.equal(readProtectedFile(originalRotation), f.bundle.privateKeyPem);
    fs.renameSync(savedBundle, bundleFile);
    writeProtectedFile(originalRotation, oldKey);
    await assert.rejects(session().recover(async () => {}), { code: "material_staging_invalid" });
    assert.equal(posts, 0);
    assert.equal(readProtectedFile(originalRotation), oldKey);
    writeProtectedFile(originalRotation, f.bundle.privateKeyPem);
  }
  await assert.rejects(session().recover(async()=>{}),{code:"material_publication_uncertain"});
  assert.equal(posts, 1);
  assert.equal(readProtectedFile(canonical),oldKey);
  assert.equal(fs.existsSync(originalRotation), false, "the durable bundle owns the exact rotation key after restart");
  assert.equal(readProtectedFile(otherRotation), f.bundle.privateKeyPem, "unrelated rotation files are preserved");
  missingVersion = true;
  await assert.rejects(session().recover(async()=>{}), { code: "material_publication_uncertain" });
  assert.equal(posts, 1, "a missing exact version must not repeat an ambiguous provider write");
  missingVersion = false;
  loseReadback=false;
  const recovered=await session().recover(async()=>{});
  assert.equal(recovered.keyRotated, true);
  assert.equal(posts, 1);
  assert.deepEqual(await session().store.fetch(1), f.bundle);
  assert.equal(readProtectedFile(canonical),f.bundle.privateKeyPem);
  assert.equal(fs.existsSync(path.join(f.directory,"keys")),false);
  assert.equal(fs.existsSync(job.keysDir),false);
  const csr=generateCsr({keyPath:canonical,subject:{commonName:"example.com"},altNames:f.bundle.sans});
  assert.equal(csr.publicKeyPem,crypto.createPublicKey(f.bundle.privateKeyPem).export({type:"spki",format:"pem"}));
  assert.notEqual(csr.publicKeyPem,crypto.createPublicKey(oldKey).export({type:"spki",format:"pem"}));
  assert.equal((await session().recover(async()=>{})).keyRotated,true,"durable rotation outcome survives repeated recovery");
  session().stage(f.bundle.certificatePem,f.bundle.privateKeyPem,f.bundle.fingerprintSha256,false);
  assert.equal((await session().recover(async()=>{})).keyRotated,false,"reuse does not report rotation");
  await assert.rejects(session().recover(async()=>{throw Object.assign(new Error("lease"),{code:"material_lease_unavailable"});}),{code:"material_lease_unavailable"});
  writeProtectedFile(canonical,oldKey);
  let leaseChecks=0;
  await assert.rejects(session().recover(async()=>{if(++leaseChecks===2)throw Object.assign(new Error("lease"),{code:"material_lease_unavailable"});}),{code:"material_lease_unavailable"});
  assert.equal(readProtectedFile(canonical),oldKey,"lease loss after Vault reconciliation prevents promotion");

  const checkpoint = path.join(session().directory, "checkpoint.json");
  const legacy = JSON.parse(readProtectedFile(checkpoint));
  delete legacy.writeAttemptTracked;
  legacy.writeAttempted = false;
  legacy.phase = "validated_staging";
  writeProtectedJson(checkpoint, legacy);
  assert.equal((await session().recover(async () => {})).status, "succeeded");
  assert.equal(posts, 1, "a legacy checkpoint with exact matching bytes requires no write");
  writeProtectedJson(checkpoint, legacy);
  missingVersion = true;
  await assert.rejects(session().recover(async () => {}), { code: "material_publication_uncertain" });
  assert.equal(posts, 1, "an unreadable legacy checkpoint remains fenced");
  missingVersion = false;
  fs.unlinkSync(bundleFile);
  fs.unlinkSync(checkpoint);
  assert.equal((await session().recover(async () => {})).status, "succeeded");
  assert.equal(posts, 1, "a recovered remote bundle cannot initiate another write");
}
test("vault-kv2 recovers exact committed material once and preserves custom issuer custody", t => verifyIssuerRecovery(t, "vault-kv2"));
test("openbao-kv2 recovers exact committed material once and preserves custom issuer custody", t => verifyIssuerRecovery(t, "openbao-kv2"));

test("bounded transport times out a stalled Vault body without exposing contents", async (t) => {
  const server=http.createServer((req,res)=>{res.writeHead(200);res.write('{"sensitive":"canary"');});
  await new Promise(r=>server.listen(0,"127.0.0.1",r));t.after(()=>{server.closeAllConnections();server.close();});
  const f=fixture(t,`http://127.0.0.1:${server.address().port}`);f.stores.customer.timeoutMs=100;
  await assert.rejects(createVaultStore(f.stores,f.intent,{fixtureLoopbackHttp:true}).fetch(1),e=>e.code==="material_store_unavailable"&&!e.message.includes("canary"));
});
