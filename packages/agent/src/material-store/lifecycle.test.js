"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const crypto = require("node:crypto");
const tls = require("node:tls");
const { protectDirectory, readProtectedFile, writeProtectedJson } = require("./index");
const { applyRestrictivePermissions } = require("../platform");
const { computeCertificateFingerprint, parseDnsSans } = require("../verify");
const { executePinnedDeployment, reconcilePinnedDeployment, preflightPinnedDeployment, deployWroteNothing } = require("./lifecycle");

test("calendar enforcement refuses a delayed deployment before material fetch or service writes", async t=>{
  const f=await fixture(t),options=f.options();
  options.job.materialDeployment.activationPolicy={method:"reload",disruptive:true,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[],validUntil:null,emergency:null};
  await assert.rejects(()=>executePinnedDeployment(options),{code:"material_maintenance_window_closed"});
  assert.equal(fs.existsSync(f.record),false);
});

async function fixture(t, platform = "linux") {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-binding-test-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const tokenFile = path.join(directory, "token");
  fs.writeFileSync(tokenFile, "isolated-vault-fixture-only", { mode: 0o600 });
  applyRestrictivePermissions(tokenFile);
  const cert = fs.readFileSync(
    path.join(__dirname, "../verify/fixtures/leaf.crt.pem"),
    "utf8",
  );
  const key = fs.readFileSync(
    path.join(__dirname, "../verify/fixtures/leaf.key.pem"),
    "utf8",
  );
  const x509 = new crypto.X509Certificate(cert);
  const ids = {
    workspaceId: crypto.randomUUID(),
    groupId: crypto.randomUUID(),
    materialVersionId: crypto.randomUUID(),
  };
  const bundle = {
    schemaVersion: 1,
    ...ids,
    certificatePem: cert,
    privateKeyPem: key,
    fingerprintSha256: computeCertificateFingerprint(cert),
    sans: parseDnsSans(x509.subjectAltName),
  };
  const server = http.createServer((req, res) => {
    res.setHeader("Connection", "close");
    res.end(
      JSON.stringify({
        data: {
          data: bundle,
          metadata: { version: 1, deletion_time: "", destroyed: false },
        },
      }),
    );
  });
  server.keepAliveTimeout=60000;
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const scope = {
    workspaceId: ids.workspaceId,
    prefix: `${ids.workspaceId}/${ids.groupId}`,
    sans: bundle.sans,
    keyAlgorithm: x509.publicKey.asymmetricKeyType,
  };
  const stores = {
    customer: {
      address: `http://127.0.0.1:${server.address().port}`,
      mount: "secret",
      tokenFile,
      timeoutMs: 10000,
      groups: { [ids.groupId]: scope },
    },
  };
  const bindingId = crypto.randomUUID();
  const deployDir = path.join(directory, "service");
  fs.mkdirSync(deployDir, { recursive: true });
  const target = {
    type: "endpoint",
    reference: "fixture",
    certPath: path.join(deployDir, "cert.pem"),
    keyPath: path.join(deployDir, "cert.pem.key"),
  };
  const bindings = {
    [bindingId]: {
      ...ids,
      agentId: "consumer-agent",
      materialStoreRef: "customer",
      deploymentProfileRef: "fixture",
      profileRevision: 1,
      authorizationRevision: 1,
      verificationPolicy: "served",
      reloadService: "fixture",
      target,
      probes: [{ dialAddress: "127.0.0.1", port: 9, sni: bundle.sans.find(san => !san.includes("*")) }],
    },
  };
  const record = path.join(
    directory,
    "state",
    "material-bindings",
    `${bindingId}.json`,
  );
  function options({ generation = 1, reload = async () => true, policy = bindings[bindingId].verificationPolicy, verificationOnly = false, checkLease = async () => {}, recoveryOnly = false, windowsConnector, onBeforeMutation, intent = {}, platform: executionPlatform = platform } = {}) {
    return {
      job: {
        workspaceId: ids.workspaceId,
        agentId: "consumer-agent",
        materialDeployment: {
          ...ids,
          bindingId,
          materialStoreRef: "customer",
          providerVersion: 1,
          fingerprintSha256: bundle.fingerprintSha256,
          generation,
          deploymentProfileRef: "fixture",
          profileRevision: 1,
          authorizationRevision: 1,
          verificationPolicy: policy,
          ...(verificationOnly ? { verificationOnly: true } : {}),
          ...intent,
        },
      },
      stores,
      bindings,
      stateDir: path.join(directory, "state"),
      policyEngine: { checkPath: () => ({ allowed: true }), checkTargetScope: () => ({allowed:true}) },
      checkLease,
      windowsConnector,
      onBeforeMutation,
      reload,
      recoveryOnly,
      fixtureLoopbackHttp: true,
      platform: executionPlatform,
    };
  }
  const deploy = (input) => executePinnedDeployment(options(input));
  return { server, deploy, options, binding: bindings[bindingId], record, target, deployDir, bindings, bindingId, bundle, ids, directory };
}

const readRecord = (file) => JSON.parse(readProtectedFile(file, 16384));

function preparationOptions(f) {
  filesOnly(f);
  f.binding.independentStaging = true;
  const instant = Date.now();
  const options = f.options({intent:{preparationOnly:true,activationPolicy:{method:"none",disruptive:false,
    requiresApproval:true,timezone:"UTC",windows:[],blackouts:[{start:new Date(instant-60000).toISOString(),end:new Date(instant+60000).toISOString()}],
    validUntil:null,emergency:null,independentStaging:true}}});
  options.now = () => instant;
  return {options,instant};
}

test("independent preparation persists exact material before a closed window without installed/served/trusted proof",async t=>{
  const f=await fixture(t),{options,instant}=preparationOptions(f);
  const result=await executePinnedDeployment(options);
  assert.equal(result.status,"succeeded");assert.equal(result.deploymentReceipt.staged,true);
  for(const flag of ["installed","bound","servedVerified","trustValidated"])assert.equal(result.deploymentReceipt[flag],false);
  assert.equal(fs.existsSync(f.target.certPath),false);assert.equal(fs.existsSync(f.target.keyPath),false);
  assert.equal(readRecord(f.record).phase,"staged");assert.equal(readRecord(f.record).uncertain,false);
  assert.doesNotMatch(JSON.stringify(result),/PRIVATE KEY|token|https?:/);
  const activate={...options,job:{...options.job,materialDeployment:{...options.job.materialDeployment}}};
  delete activate.job.materialDeployment.preparationOnly;
  await assert.rejects(executePinnedDeployment(activate),{code:"material_maintenance_window_closed"});
  activate.now=()=>instant+60001;
  const installed=await executePinnedDeployment(activate);
  assert.equal(installed.status,"succeeded");assert.equal(installed.deploymentReceipt.installed,true);
  assert.equal(installed.deploymentReceipt.servedVerified,false);
});

test("preparation recovery preserves the original scope after lease loss and rejects changed or stale generations",async t=>{
  const f=await fixture(t),{options}=preparationOptions(f);let checks=0;
  options.checkLease=async()=>{if(++checks===3)throw Object.assign(new Error(),{code:"material_lease_unavailable"});};
  await assert.rejects(executePinnedDeployment(options),{code:"material_lease_unavailable"});
  assert.equal(fs.existsSync(f.target.certPath),false);
  options.checkLease=async()=>{};options.recoveryOnly=true;
  assert.equal((await executePinnedDeployment(options)).deploymentReceipt.staged,true);
  const original=structuredClone(options.job);
  options.job.materialDeployment.authorizationRevision=2;f.binding.authorizationRevision=2;
  await assert.rejects(executePinnedDeployment(options),{code:"material_stale_generation"});
  f.binding.authorizationRevision=1;options.job=structuredClone(original);options.job.materialDeployment.generation=2;
  assert.equal((await executePinnedDeployment(options)).deploymentReceipt.staged,true);
  assert.equal(readRecord(f.record).generation,2);
  options.job=original;
  await assert.rejects(executePinnedDeployment(options),{code:"material_stale_generation"});
});

test("independent preparation requires customer-local opt-in, bounded authority and a preparation-only intent",async t=>{
  const f=await fixture(t),{options,instant}=preparationOptions(f);
  f.binding.independentStaging=false;
  await assert.rejects(executePinnedDeployment(options),{code:"material_staging_policy_denied"});
  assert.equal(fs.existsSync(options.stateDir),false);
  f.binding.independentStaging=true;options.job.materialDeployment.verificationOnly=true;
  await assert.rejects(executePinnedDeployment(options),{code:"material_staging_policy_denied"});
  delete options.job.materialDeployment.verificationOnly;
  options.job.materialDeployment.activationPolicy.validUntil=new Date(instant).toISOString();
  await assert.rejects(executePinnedDeployment(options),{code:"material_activation_authorization_expired"});
  assert.equal(fs.existsSync(f.target.certPath),false);
});

test("a missing or replaced prepared bundle cannot authorize activation after restart",async t=>{
  const f=await fixture(t),{options,instant}=preparationOptions(f);
  await executePinnedDeployment(options);
  delete options.job.materialDeployment.preparationOnly;options.now=()=>instant+60001;
  const stagedFile=path.join(options.stateDir,"material-consumer-staging",f.bindingId,"1","bundle.json");
  writeProtectedJson(stagedFile,{...f.bundle,materialVersionId:crypto.randomUUID()});
  await assert.rejects(executePinnedDeployment(options));
  fs.unlinkSync(stagedFile);
  await assert.rejects(executePinnedDeployment(options),{code:"material_staging_unavailable"});
  assert.equal(fs.existsSync(f.target.certPath),false);
});

test("activation refuses changed version, fingerprint, or authority after preparation", async t => {
  const f = await fixture(t), { options, instant } = preparationOptions(f);
  await executePinnedDeployment(options);
  delete options.job.materialDeployment.preparationOnly;
  options.now = () => instant + 60001;
  const intent = options.job.materialDeployment;
  const original = structuredClone(intent);
  for (const change of [
    { providerVersion: 2 },
    { materialVersionId: crypto.randomUUID() },
    { fingerprintSha256: "a".repeat(64) },
    { authorizationRevision: 2 },
  ]) {
    Object.assign(intent, original, change);
    if (change.authorizationRevision) f.binding.authorizationRevision = change.authorizationRevision;
    await assert.rejects(executePinnedDeployment(options), { code: "material_stale_generation" });
    f.binding.authorizationRevision = original.authorizationRevision;
    assert.equal(fs.existsSync(f.target.certPath), false);
    assert.equal(fs.existsSync(f.target.keyPath), false);
  }
});

test("calendar is checked after slow filesystem preparation immediately before the first live write",async t=>{
  const f=await fixture(t);filesOnly(f);let instant=Date.now();
  const policy={method:"none",disruptive:false,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[{start:new Date(instant+1000).toISOString(),end:new Date(instant+60000).toISOString()}],validUntil:null,emergency:null};
  const options=f.options({intent:{activationPolicy:policy},onBeforeMutation:()=>{instant+=2000;}});options.now=()=>instant;
  const result=await executePinnedDeployment(options);
  assert.equal(result.status,"failed");assert.equal(result.errorMessage,"material_maintenance_window_closed");
  assert.equal(fs.existsSync(f.target.certPath),false);assert.equal(fs.existsSync(f.record),false);
});

function filesOnly(f) {
  f.binding.verificationPolicy = "installed";
  delete f.binding.reloadService;
  f.binding.probes = [];
}

function fullChain(f) {
  f.bundle.certificatePem = fs.readFileSync(path.join(__dirname, "../verify/fixtures/chain-leaf-fullchain.crt.pem"), "utf8");
  f.bundle.privateKeyPem = fs.readFileSync(path.join(__dirname, "../verify/fixtures/chain-leaf.key.pem"), "utf8");
  f.bundle.fingerprintSha256 = computeCertificateFingerprint(f.bundle.certificatePem);
  f.bundle.sans.splice(0, f.bundle.sans.length, ...parseDnsSans(new crypto.X509Certificate(f.bundle.certificatePem).subjectAltName));
}
test("customer-local preflight reads the exact version without creating files, acquiring locks or reloading",async t=>{
  const f=await fixture(t);filesOnly(f);
  const options=f.options();let checks=0;options.checkLease=async()=>{checks++;};
  options.reload=()=>assert.fail("Preflight must never reload");
  const result=await preflightPinnedDeployment(options);
  assert.equal(result.readOnly,true);assert.equal(result.ready,true);assert.equal(checks,2);
  assert.equal(fs.existsSync(options.stateDir),false);
  assert.equal(fs.existsSync(f.target.certPath),false);
  assert.ok(result.diagnostics.some(item=>item.code==="material_exact_version_authorized"));
  assert.ok(!JSON.stringify(result).includes("PRIVATE KEY"));
});
test("customer-local preflight accepts a valid large binding journal without mutation",async t=>{
  const f=await fixture(t);filesOnly(f);
  // PEM permits whitespace, and a real certificate chain or a SAN-rich leaf
  // can exceed 16 KiB while staying within the supported bundle size.
  f.bundle.certificatePem += "\n".repeat(20000);
  const options=f.options();
  assert.equal((await f.deploy()).status,"succeeded");
  assert.ok(fs.statSync(f.record).size>16384);
  const before=fs.readFileSync(f.record);
  const {readBindingPreflightIntent}=require("../../bin/preflight-material-binding");
  assert.deepEqual(readBindingPreflightIntent(options.stateDir,f.bindingId),JSON.parse(before).intent);
  const result=await preflightPinnedDeployment(options);
  assert.equal(result.ready,true);
  assert.ok(!result.diagnostics.some(item=>item.code==="material_binding_state_invalid"));
  assert.deepEqual(fs.readFileSync(f.record),before);
  // The shared journal limit remains bounded; public intent files keep their
  // smaller independent limit.
  const {MAX_BINDING_JOURNAL_BYTES}=require("./index");
  writeProtectedJson(f.record,{intent:options.job.materialDeployment,certificatePem:"x".repeat(MAX_BINDING_JOURNAL_BYTES)});
  assert.throws(()=>readBindingPreflightIntent(options.stateDir,f.bindingId));
  const intentFile=path.join(f.deployDir,"oversized-intent.json");
  writeProtectedJson(intentFile,{bindingId:f.bindingId,activationPolicy:"x".repeat(16384)});
  assert.throws(()=>require("../../bin/preflight-material-binding").readPublicPreflightIntent(intentFile,f.bindingId));
});
for (const provider of ["vault-kv2", "openbao-kv2"]) test(`downloaded ${provider} preflight intent reaches the exact customer-local store without mutation`,async t=>{
  const f=await fixture(t);filesOnly(f);
  const options=f.options({intent:{provider}}),{readPublicPreflightIntent}=require("../../bin/preflight-material-binding");
  options.stores.customer.provider=provider;
  const file=path.join(f.deployDir,"public-intent.json"),intent={...options.job.materialDeployment};delete intent.workspaceId;
  writeProtectedJson(file,intent);options.job.materialDeployment=readPublicPreflightIntent(file,intent.bindingId);
  assert.equal(options.job.materialDeployment.provider,provider);
  assert.equal((await preflightPinnedDeployment(options)).ready,true);
  assert.equal(fs.existsSync(options.stateDir),false);assert.equal(fs.existsSync(f.target.certPath),false);
});

test("preflight before the first deployment accepts only a public intent bound to the configured consumer",async t=>{
  const f=await fixture(t);filesOnly(f);const options=f.options(),{readPublicPreflightIntent}=require("../../bin/preflight-material-binding");
  const file=path.join(f.deployDir,"public-intent.json"),intent={...options.job.materialDeployment};delete intent.workspaceId;writeProtectedJson(file,intent);
  options.job.materialDeployment=readPublicPreflightIntent(file,intent.bindingId);
  assert.equal((await preflightPinnedDeployment(options)).ready,true);assert.equal(fs.existsSync(options.stateDir),false);
  writeProtectedJson(file,{...intent,tokenFile:"not-a-public-field"});assert.throws(()=>readPublicPreflightIntent(file,intent.bindingId),{code:"material_preflight_intent_invalid"});
  writeProtectedJson(file,intent);assert.throws(()=>readPublicPreflightIntent(file,crypto.randomUUID()),{code:"material_preflight_intent_invalid"});
});

test("preflight reports service existence as unknown rather than inferring it from configured command references",async t=>{
  const f=await fixture(t),options=f.options();f.binding.reloadCommandRefs={validate:"fixture.validate",reload:"fixture.reload"};
  options.policyEngine.checkCommandRef=()=>({allowed:true});
  const result=await preflightPinnedDeployment(options);
  assert.equal(result.ready,false);assert.ok(result.diagnostics.some(item=>item.code==="material_reload_allowlist" && item.status==="passed"));
  assert.ok(result.diagnostics.some(item=>item.code==="material_service_target_unverified" && item.status==="unknown"));
  assert.equal(fs.existsSync(f.target.certPath),false);assert.equal(fs.existsSync(options.stateDir),false);
});
test("read-only preflight can establish local TLS listener presence without claiming deployment or running a command",async t=>{
  const f=await fixture(t),options=f.options();f.binding.reloadCommandRefs={validate:"fixture.validate",reload:"fixture.reload"};options.policyEngine.checkCommandRef=()=>({allowed:true});
  const server=require("node:tls").createServer({cert:fs.readFileSync(path.join(__dirname,"../verify/fixtures/leaf.crt.pem")),key:fs.readFileSync(path.join(__dirname,"../verify/fixtures/leaf.key.pem"))},socket=>socket.end());
  await new Promise(resolve=>server.listen(0,"127.0.0.1",resolve));t.after(()=>new Promise(resolve=>server.close(resolve)));
  f.binding.probes=[{dialAddress:"127.0.0.1",port:server.address().port,sni:"example.com"}];
  const result=await preflightPinnedDeployment(options);assert.equal(result.ready,true);assert.ok(result.diagnostics.some(item=>item.code==="material_service_listener_present" && item.status==="passed"));
  assert.equal(result.deploymentReceipt,undefined);assert.equal(fs.existsSync(f.target.certPath),false);assert.equal(fs.existsSync(options.stateDir),false);
});

test("files-only delivery writes and reads back the actual pair without reload or TLS", async (t) => {
  const f = await fixture(t);
  filesOnly(f);
  delete f.binding.probes;
  t.mock.method(require("node:tls"), "connect", () => assert.fail("files-only must not probe TLS"));
  const result = await f.deploy({ reload: () => assert.fail("files-only must not reload") });
  assert.equal(result.status, "succeeded");
  assert.ok(new crypto.X509Certificate(fs.readFileSync(f.target.certPath)).checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(f.target.keyPath))));
  for (const key of ["fetched", "installed"]) assert.equal(result.deploymentReceipt[key], true);
  for (const key of ["bound", "servedVerified", "trustValidated"]) assert.equal(result.deploymentReceipt[key], false);
  assert.equal(readRecord(f.record).uncertain, false);
  assert.equal((await f.deploy({ recoveryOnly: true })).status, "succeeded");
});

for (const splitChain of [false, true]) {
  test(`installed-only reconciliation rejects an incomplete ${splitChain ? "separate" : "combined"} chain without clearing uncertainty`, async t => {
    const f = await fixture(t);
    filesOnly(f); fullChain(f);
    if (splitChain) f.target.chainPath = path.join(f.deployDir, "chain.pem");
    const interrupted = await f.deploy({ checkLease: async () => { if (fs.existsSync(f.target.certPath)) throw new Error("interrupted after readback"); } });
    assert.equal(interrupted.status, "orphaned_unknown_effect");
    assert.equal(readRecord(f.record).uncertain, true);
    const leaf = f.bundle.certificatePem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/)[0];
    fs.writeFileSync(splitChain ? f.target.chainPath : f.target.certPath, splitChain ? "\n" : leaf);
    await assert.rejects(reconcilePinnedDeployment(f.options()), { code: "material_reconciliation_mismatch" });
    assert.equal(readRecord(f.record).uncertain, true);
    await assert.rejects(f.deploy({ generation: 2, verificationOnly: true }), { code: "material_binding_uncertain" });
  });
}

test("original-obligation reconciliation requires protected exact intent and fresh lease without destination writes", async t => {
  const f = await fixture(t); filesOnly(f);
  const originalJobId = crypto.randomUUID(), options = f.options();
  options.job.jobId = originalJobId;
  options.checkLease = async () => { if (fs.existsSync(f.target.certPath)) throw new Error("interrupted after readback"); };
  assert.equal((await executePinnedDeployment(options)).status, "orphaned_unknown_effect");
  const saved = readRecord(f.record), cert = fs.readFileSync(f.target.certPath), key = fs.readFileSync(f.target.keyPath);
  assert.equal(saved.originalJobId, originalJobId);
  const inspect = {...f.options(), originalJobId, reload: () => assert.fail("Reconciliation must not reload")};
  await assert.rejects(reconcilePinnedDeployment({...inspect, originalJobId:crypto.randomUUID()}), {code:"material_reconciliation_evidence_mismatch"});
  writeProtectedJson(f.record, {...saved, intent:undefined});
  await assert.rejects(reconcilePinnedDeployment(inspect), {code:"material_reconciliation_evidence_missing"});
  writeProtectedJson(f.record, {...saved, intent:{...saved.intent, preparationOnly:true}});
  await assert.rejects(reconcilePinnedDeployment(inspect), {code:"material_reconciliation_evidence_mismatch"});
  writeProtectedJson(f.record, {...saved, phase:"staged"});
  await assert.rejects(reconcilePinnedDeployment(inspect), {code:"material_reconciliation_mismatch"});
  writeProtectedJson(f.record, saved);
  let renewals = 0;
  await assert.rejects(reconcilePinnedDeployment({...inspect, checkLease:async()=>{if(++renewals===2)throw new Error("lease lost after inspection");}}), /lease lost/);
  assert.equal(readRecord(f.record).uncertain, true);
  // A legacy journal still contains the exact original frozen intent, including
  // the phase, which maps to the server's unique rollout/binding obligation.
  const legacy = {...saved}; delete legacy.originalJobId;
  writeProtectedJson(f.record, legacy);
  assert.equal((await reconcilePinnedDeployment(inspect)).reconciled, true);
  assert.equal(readRecord(f.record).uncertain, false);
  assert.equal((await reconcilePinnedDeployment(inspect)).reconciled, true);
  assert.deepEqual(fs.readFileSync(f.target.certPath), cert);
  assert.deepEqual(fs.readFileSync(f.target.keyPath), key);
  fs.unlinkSync(f.record);
  await assert.rejects(reconcilePinnedDeployment(inspect), {code:"material_reconciliation_evidence_missing"});
});

test("legacy file-only journals use the exact provider pin to recover public chain proof", async t => {
  const f = await fixture(t); filesOnly(f); fullChain(f);
  await f.deploy({ checkLease: async () => { if (fs.existsSync(f.target.certPath)) throw new Error("interrupted after readback"); } });
  const saved = readRecord(f.record);
  delete saved.certificatePem;
  writeProtectedJson(f.record, saved);
  assert.equal((await reconcilePinnedDeployment(f.options())).reconciled, true);
  assert.equal(readRecord(f.record).uncertain, false);
  assert.equal((await f.deploy({ recoveryOnly: true })).status, "succeeded");
});
test("manual activation permits read-only verification but never authorizes destination mutation",async t=>{
  const f=await fixture(t);filesOnly(f);assert.equal((await f.deploy()).status,"succeeded");
  const before=fs.readFileSync(f.target.certPath);
  f.binding.activationMethod="manual";
  const options=f.options({generation:2,verificationOnly:true,reload:()=>assert.fail("Manual verification must never reload")});
  options.job.materialDeployment.activationPolicy={method:"manual",disruptive:true,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[],validUntil:null,emergency:null};
  assert.equal((await executePinnedDeployment(options)).status,"succeeded");
  assert.deepEqual(fs.readFileSync(f.target.certPath),before);
  const mutating=f.options({generation:3});mutating.job.materialDeployment.activationPolicy=options.job.materialDeployment.activationPolicy;
  await assert.rejects(()=>executePinnedDeployment(mutating),{code:"material_activation_policy_denied"});
});

test("files-only rejects mismatched local policy, service hooks, and stale generations before writing", async (t) => {
  const f = await fixture(t);
  filesOnly(f);
  await assert.rejects(f.deploy({ policy: "trust" }), { code: "material_binding_policy_denied" });
  for (const extra of [{ reloadService: "nginx" }, { reloadCommandRefs: [] }, { probes: [{ dialAddress: "localhost" }] }]) {
    const original = { ...f.binding };
    Object.assign(f.binding, extra);
    await assert.rejects(f.deploy(), { code: "material_binding_policy_denied" });
    for (const key of Object.keys(extra)) delete f.binding[key];
    Object.assign(f.binding, original);
  }
  assert.equal(fs.existsSync(f.target.certPath), false);
  assert.equal((await f.deploy({ generation: 2 })).status, "succeeded");
  await assert.rejects(f.deploy({ generation: 1 }), { code: "material_stale_generation" });
});

test("files-only reconcile proves the pair after uncertainty and recovery keeps file-only assurance", async (t) => {
  const f = await fixture(t);
  filesOnly(f);
  const result = await f.deploy({ checkLease: async () => { if (fs.existsSync(f.target.certPath)) throw new Error("lost lease after install"); } });
  assert.equal(result.status, "orphaned_unknown_effect");
  assert.equal(readRecord(f.record).uncertain, true);
  await assert.rejects(f.deploy({ recoveryOnly: true }), { code: "material_binding_uncertain" });
  t.mock.method(require("node:tls"), "connect", () => assert.fail("reconcile must not probe"));
  assert.equal((await reconcilePinnedDeployment(f.options())).reconciled, true);
  assert.equal(readRecord(f.record).uncertain, false);
  assert.equal((await f.deploy({ recoveryOnly: true })).status, "succeeded");
  fs.writeFileSync(f.target.keyPath, "not a key");
  await assert.rejects(reconcilePinnedDeployment(f.options()));
});

test("files-only verification checks the disk without repairing missing or altered files", async (t) => {
  const f = await fixture(t);
  filesOnly(f);
  assert.equal((await f.deploy()).status, "succeeded");
  assert.equal((await f.deploy({ generation: 2, verificationOnly: true })).status, "succeeded");
  fs.unlinkSync(f.target.certPath);
  const result = await f.deploy({ generation: 3, verificationOnly: true });
  assert.equal(result.status, "failed");
  assert.equal(result.errorMessage, "material_drift_detected");
  assert.equal(result.deploymentReceipt.installed, false);
  assert.equal(fs.existsSync(f.target.certPath), false);
});

test("installed readback rejects non-certificate payloads appended to a matching leaf", async t => {
  const f = await fixture(t); filesOnly(f);
  assert.equal((await f.deploy()).status, "succeeded");
  fs.appendFileSync(f.target.certPath, f.bundle.privateKeyPem);
  const result = await f.deploy({ generation: 2, verificationOnly: true });
  assert.equal(result.status, "failed");
  assert.equal(result.deploymentReceipt.installed, false);
  assert.equal(readProtectedFile(f.record).includes("PRIVATE KEY"), false);
});

test("a deploy rejected before any write leaves no uncertain marker and can be retried", async (t) => {
  const f = await fixture(t);
  const missingDir = path.join(f.deployDir, "absent");
  const goodCert = f.target.certPath;
  f.target.certPath = path.join(missingDir, "cert.pem");
  const rejected = await f.deploy();
  assert.equal(rejected.status, "failed");
  assert.equal(rejected.errorMessage, "material_install_failed");
  assert.equal(
    fs.existsSync(f.record),
    false,
    "no marker may outlive a deploy that wrote nothing",
  );

  f.target.certPath = goodCert;
  const retried = await f.deploy({ reload: async () => false });
  // The retry reached the destination instead of stopping at the marker check.
  assert.equal(retried.errorMessage, "material_reload_failed");
  assert.equal(fs.existsSync(goodCert), true);
});

test("a read failure on the existing destination restores the previous binding record", async (t) => {
  const f = await fixture(t);
  fs.mkdirSync(f.target.certPath);
  const previous = {
    generation: 1,
    intentHash: "0".repeat(64),
    intent: {},
    uncertain: false,
    receipt: { schemaVersion: 1 },
  };
  fs.mkdirSync(path.dirname(f.record), { recursive: true });
  writeProtectedJson(f.record, previous);
  const rejected = await f.deploy({ generation: 2 });
  assert.equal(rejected.status, "failed");
  assert.deepEqual(readRecord(f.record), previous);
});

test("a failure after files were written stays uncertain and blocks later jobs", async (t) => {
  const f = await fixture(t);
  const ambiguous = await f.deploy({ reload: async () => false });
  assert.equal(ambiguous.status, "orphaned_unknown_effect");
  assert.equal(readRecord(f.record).uncertain, true);
  await assert.rejects(f.deploy(), { code: "material_binding_uncertain" });
});

test("only deploy failures that provably wrote nothing are treated as clean", () => {
  for (const stage of [
    "validate",
    "realpath",
    "realpath-policy",
    "read-key",
    "read-existing",
    "backup",
    "permissions",
  ]) {
    assert.equal(deployWroteNothing({ deployed: false, stage }), true, stage);
  }
  assert.equal(
    deployWroteNothing({ deployed: false, stage: "write", rolledBack: true }),
    true,
  );
  assert.equal(
    deployWroteNothing({ deployed: false, stage: "write", rolledBack: false }),
    false,
  );
  assert.equal(deployWroteNothing({ deployed: false, stage: "write" }), false);
  assert.equal(deployWroteNothing({ deployed: false }), false);
  assert.equal(deployWroteNothing(undefined), false);
});

async function windowsFixture(t) {
  const f=await fixture(t,"win32"),binding=f.bindings[f.bindingId];
  const listener=tls.createServer({cert:f.bundle.certificatePem,key:f.bundle.privateKeyPem},socket=>socket.end());
  await new Promise(resolve=>listener.listen(0,"127.0.0.1",resolve));t.after(()=>new Promise(resolve=>listener.close(resolve)));
  Object.assign(binding,{connector:"windows-material-iis-v1",serviceAccountSids:["S-1-5-82-123-456"],
    target:{type:"windows-iis",reference:"iis-web-01",store:"My",binding:{site:"Qualification",address:"127.0.0.1",port:listener.address().port,store:"My",sniHost:binding.probes[0].sni}},
    probes:[{...binding.probes[0],port:listener.address().port}]});
  let installed=false,bound=false,interrupted=false,imports=0,activations=0;
  const connector={withLock:work=>work(),preflight:()=>Promise.resolve(),
    import:()=>{imports++;installed=true;return Promise.resolve();},
    activate:()=>{activations++;if(interrupted)throw Object.assign(new Error(),{code:"material_windows_activation_failed"});bound=true;return Promise.resolve();},
    verify:()=>Promise.resolve(installed&&bound)};
  return {...f,binding,connector,interrupt:()=>{interrupted=true;},repair:()=>{bound=true;interrupted=false;},get imports(){return imports;},get activations(){return activations;}};
}
test("IIS method policy cannot substitute a restart or reload for the typed local rebind",async t=>{
  const f=await windowsFixture(t);
  const policy={method:"controlled-restart",disruptive:true,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[],validUntil:null,emergency:null};
  await assert.rejects(f.deploy({windowsConnector:f.connector,intent:{activationPolicy:policy}}),{code:"material_activation_policy_denied"});
  assert.equal(f.imports,0);assert.equal(f.activations,0);
});
test("IIS rechecks maintenance after preflight and between import and rebind",async t=>{
  for(const boundary of ["preflight","import"]){
    const f=await windowsFixture(t);let instant=Date.now();
    const policy={method:"rebind",disruptive:false,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[{start:new Date(instant+1000).toISOString(),end:new Date(instant+60000).toISOString()}],validUntil:null,emergency:null};
    const original=f.connector[boundary];f.connector[boundary]=async(...args)=>{await original(...args);instant+=2000;};
    const options=f.options({windowsConnector:f.connector,intent:{activationPolicy:policy}});options.now=()=>instant;
    const result=await executePinnedDeployment(options);
    assert.equal(result.status,boundary==="import"?"orphaned_unknown_effect":"failed");
    assert.equal(f.imports,boundary==="import"?1:0);assert.equal(f.activations,0);
  }
});
test("Windows consumer state is independent and a pinned retry verifies the actual TLS listener",async t=>{
  const f=await windowsFixture(t);let markers=0;
  const first=await f.deploy({windowsConnector:f.connector,onBeforeMutation:()=>{markers++;}});
  assert.equal(first.status,"succeeded");assert.equal(first.deploymentReceipt.servedVerified,true);assert.equal(markers,1);
  const duplicate=await f.deploy({windowsConnector:f.connector});assert.equal(duplicate.status,"succeeded");
  assert.equal(readRecord(f.record).uncertain,false);
  const otherId=crypto.randomUUID();f.bindings[otherId]={...f.binding,deploymentProfileRef:"other-site"};
  const other=await f.deploy({windowsConnector:f.connector,intent:{bindingId:otherId,deploymentProfileRef:"other-site"}});
  assert.equal(other.status,"succeeded");assert.equal(other.deploymentReceipt.materialVersionId,first.deploymentReceipt.materialVersionId);
  assert.notEqual(other.deploymentReceipt.bindingId,first.deploymentReceipt.bindingId);
  assert.equal(JSON.stringify(first).includes("PRIVATE KEY"),false);
  // A new, approved generation can explicitly select the same retained
  // material; generation order, rather than version order, fences rollback.
  assert.equal((await f.deploy({generation:3,windowsConnector:f.connector})).status,"succeeded");
  await assert.rejects(f.deploy({generation:2,windowsConnector:f.connector}),{code:"material_stale_generation"});
});
test("Windows interrupted activation requires verified local reconciliation and original signed intent retry",async t=>{
  const f=await windowsFixture(t);f.interrupt();
  const failed=await f.deploy({windowsConnector:f.connector});
  assert.equal(failed.status,"orphaned_unknown_effect");assert.equal(failed.deploymentReceipt.installed,true);assert.equal(failed.deploymentReceipt.servedVerified,false);
  await assert.rejects(f.deploy({windowsConnector:f.connector}),{code:"material_binding_uncertain"});
  const saved=readRecord(f.record);
  const options={job:{workspaceId:f.ids.workspaceId,agentId:"consumer-agent",materialDeployment:saved.intent},bindings:f.bindings,stateDir:path.join(f.directory,"state"),policyEngine:{checkTargetScope:()=>({allowed:true})},windowsConnector:f.connector,platform:"win32"};
  await assert.rejects(reconcilePinnedDeployment(options),{code:"material_reconciliation_mismatch"});
  f.repair();assert.equal((await reconcilePinnedDeployment(options)).reconciled,true);
  assert.equal((await f.deploy({windowsConnector:f.connector})).status,"succeeded");
});
test("Windows verification-only detects drift without import, activation, or a mutation marker",async t=>{
  const f=await windowsFixture(t);
  const result=await f.deploy({windowsConnector:f.connector,intent:{verificationOnly:true},onBeforeMutation:()=>assert.fail("mutation")});
  assert.equal(result.status,"failed");assert.equal(f.imports,0);assert.equal(f.activations,0);
});

test("Windows IIS refuses installed-only assurance before helpers, staging or reload", async t => {
  const f = await windowsFixture(t);
  filesOnly(f);
  await assert.rejects(f.deploy({ windowsConnector: f.connector, onBeforeMutation: () => assert.fail("mutation"),
    reload: () => assert.fail("reload") }), { code: "material_windows_policy_denied" });
  assert.equal(f.imports, 0); assert.equal(f.activations, 0);
  assert.equal(fs.existsSync(path.join(f.directory, "state")), false);
});

for (const [platform, type] of [["win32", "endpoint"], ["linux", "windows-iis"], ["darwin", "endpoint"], ["darwin", "windows-iis"]]) {
  test(`${platform} rejects shared ${type} before staging, reload or native mutation`, async t => {
    const f = await fixture(t, platform);
    f.bindings[f.bindingId].target.type = type;
    const untouched = () => assert.fail("unsupported combination reached execution");
    for (const verificationOnly of [false, true]) {
      await assert.rejects(f.deploy({ intent: { verificationOnly }, checkLease: untouched,
        reload: untouched, onBeforeMutation: untouched,
        windowsConnector: { withLock: untouched, import: untouched, activate: untouched } }),
      { code: "material_platform_unqualified" });
    }
    assert.equal(fs.existsSync(path.join(f.directory, "state")), false);
    assert.deepEqual(fs.readdirSync(f.deployDir), []);
    await assert.rejects(reconcilePinnedDeployment({
      job: { workspaceId: f.ids.workspaceId, agentId: "consumer-agent", materialDeployment: {
        ...f.ids, bindingId: f.bindingId, generation: 1, materialStoreRef: "customer",
        deploymentProfileRef: "fixture", profileRevision: 1, authorizationRevision: 1,
        verificationPolicy: "served",
      } }, bindings: f.bindings, stateDir: path.join(f.directory, "state"), policyEngine: {}, platform,
    }), { code: "material_platform_unqualified" });
    assert.equal(fs.existsSync(path.join(f.directory, "state")), false);
  });
}

test("Linux endpoint deployment still installs the pair, reloads and verifies served TLS", async t => {
  const f = await fixture(t);
  const listener = tls.createServer({ cert: f.bundle.certificatePem, key: f.bundle.privateKeyPem }, socket => socket.end());
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => listener.close(resolve)));
  f.bindings[f.bindingId].probes[0].port = listener.address().port;
  let reloads = 0;
  const result = await f.deploy({ reload: async () => { reloads++; return true; } });
  assert.equal(result.status, "succeeded");
  assert.equal(result.deploymentReceipt.servedVerified, true);
  assert.equal(reloads, 1);
  assert.equal(fs.readFileSync(f.target.keyPath, "utf8"), f.bundle.privateKeyPem);
  assert.equal(readRecord(f.record).uncertain, false);
});

test("Linux trust deployment requires the pinned listener and its trusted full chain", async t => {
  const f = await fixture(t); fullChain(f);
  f.binding.verificationPolicy = "trust";
  const blocks = f.bundle.certificatePem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  assert.ok(blocks.length > 1);
  const caFile = path.join(f.directory, "trusted-ca.pem");
  const roots = fs.readFileSync(path.join(__dirname, "../verify/fixtures/leaf-fullchain.crt.pem"), "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  fs.writeFileSync(caFile, roots.at(-1));
  const listener = tls.createServer({ cert: f.bundle.certificatePem, key: f.bundle.privateKeyPem }, socket => socket.end());
  await new Promise(resolve => listener.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise(resolve => listener.close(resolve)));
  f.binding.probes = [{ dialAddress: "127.0.0.1", port: listener.address().port,
    sni: f.bundle.sans.find(name => !name.includes("*")), trustCaFile: caFile }];
  const deployed = await f.deploy();
  assert.equal(deployed.status, "succeeded", deployed.errorMessage);
  assert.equal(deployed.deploymentReceipt.trustValidated, true);
  fs.writeFileSync(caFile, fs.readFileSync(path.join(__dirname, "../verify/fixtures/leaf.crt.pem")));
  const failed = await f.deploy({ generation: 2, verificationOnly: true });
  assert.equal(failed.status, "failed");
  assert.equal(failed.deploymentReceipt.installed, true);
  assert.equal(failed.deploymentReceipt.trustValidated, false);
});

test("Windows shared IIS refuses an untyped connector before any helper or filesystem effects", async t => {
  const f = await fixture(t, "win32");
  const binding = f.bindings[f.bindingId];
  Object.assign(binding, { connector: "powershell", serviceAccountSids: [],
    target: { type: "windows-iis", reference: "site", store: "My", binding: {
      site: "Review", address: "127.0.0.1", port: 9, store: "My", sniHost: binding.probes[0].sni,
    } } });
  const untouched = () => assert.fail("untyped connector reached execution");
  await assert.rejects(f.deploy({ checkLease: untouched, reload: untouched,
    windowsConnector: { withLock: untouched }, onBeforeMutation: untouched }),
  { code: "material_windows_policy_denied" });
  assert.equal(fs.existsSync(path.join(f.directory, "state")), false);
  assert.deepEqual(fs.readdirSync(f.deployDir), []);
});
test("Windows rejects wrong authorization, wrong hostname, broad ACLs and lease loss before import",async t=>{
  const f=await windowsFixture(t);
  await assert.rejects(f.deploy({windowsConnector:f.connector,intent:{authorizationRevision:2}}),{code:"material_binding_policy_denied"});
  const good=f.binding.probes[0].sni;f.binding.probes[0].sni="wrong-identity.test";f.binding.target.binding.sniHost="wrong-identity.test";
  assert.deepEqual(await f.deploy({ windowsConnector: f.connector }), { status: "failed", errorMessage: "material_probe_identity_mismatch" });
  f.binding.probes[0].sni=good;f.binding.target.binding.sniHost=good;
  f.binding.serviceAccountSids=["S-1-1-0"];
  await assert.rejects(f.deploy({windowsConnector:f.connector}),{code:"material_windows_policy_denied"});
  f.binding.serviceAccountSids=[];
  await assert.rejects(f.deploy({windowsConnector:f.connector,checkLease:()=>{throw Object.assign(new Error(),{code:"material_lease_unavailable"});}}),{code:"material_lease_unavailable"});
  assert.equal(f.imports,0);assert.equal(fs.existsSync(f.record),false);
  let leases=0;
  const expired=await f.deploy({windowsConnector:f.connector,checkLease:()=>{
    if(++leases===3)throw Object.assign(new Error(),{code:"material_lease_unavailable"});
  }});
  assert.equal(expired.status,"failed");assert.equal(expired.errorMessage,"material_lease_unavailable");
  assert.equal(f.imports,0);assert.equal(fs.existsSync(f.record),false,"a revoked lease after native preflight still causes no import");
});

for (const platform of ["win32", "darwin"]) {
  test(`read-only preflight refuses an unqualified ${platform} endpoint before provider access`, async t => {
    const f = await fixture(t), options = f.options({ platform });
    let leases = 0;
    options.checkLease = async () => { leases++; };
    const result = await preflightPinnedDeployment(options);
    assert.equal(result.ready, false);
    assert.ok(result.diagnostics.some(row => row.code === "material_platform_unqualified" && row.status === "blocked"));
    assert.equal(leases, 0);
    assert.equal(fs.existsSync(options.stateDir), false);
  });
}

test("read-only preflight uses the provider-neutral material-store entry point", async t => {
  const storePath = require.resolve("./index");
  const lifecyclePath = require.resolve("./lifecycle");
  const original = require.cache[storePath].exports;
  let factories = 0;
  try {
    require.cache[storePath].exports = { ...original,
      createVaultStore: () => assert.fail("preflight bypassed provider dispatch"),
      createMaterialStore: (...args) => { factories++; return original.createVaultStore(...args); },
    };
    delete require.cache[lifecyclePath];
    const f = await fixture(t);
    const result = await require("./lifecycle").preflightPinnedDeployment(f.options());
    assert.equal(factories, 1);
    assert.ok(result.diagnostics.some(row => row.code === "material_exact_version_authorized" && row.status === "passed"));
  } finally {
    require.cache[storePath].exports = original;
    delete require.cache[lifecyclePath];
  }
});


test("Linux verification-only preflight needs a listener but no reload authority", async (t) => {
  const f = await fixture(t);
  const server = tls.createServer({ cert: f.bundle.certificatePem, key: f.bundle.privateKeyPem }, (socket) => socket.end());
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  f.binding.probes[0].port = server.address().port;
  delete f.binding.reloadService;
  const options = f.options({ verificationOnly: true });
  assert.equal((await preflightPinnedDeployment(options)).ready, true);

  f.binding.activationMethod = "manual";
  const policy = { method: "manual", disruptive: false, requiresApproval: false,
    timezone: "UTC", windows: [], blackouts: [], validUntil: null, emergency: null };
  options.job.materialDeployment.activationPolicy = policy;
  assert.equal((await preflightPinnedDeployment(options)).ready, true);

  const mutating = f.options();
  const report = await preflightPinnedDeployment(mutating);
  assert.equal(report.ready, false);
  assert.ok(report.diagnostics.some(({ code, status }) => code === "material_reload_allowlist" && status === "blocked"));

  mutating.job.materialDeployment.activationPolicy = policy;
  assert.equal((await preflightPinnedDeployment(mutating)).diagnostics[0].code, "material_activation_policy_denied");
  assert.equal((await preflightPinnedDeployment(f.options({ intent: { authorizationRevision: 2 } }))).diagnostics[0].code, "material_binding_policy_denied");
  f.binding.probes[0].port = 0;
  assert.equal((await preflightPinnedDeployment(options)).diagnostics[0].code, "material_probe_config_invalid");
});

test("native IIS preflight uses the typed binding without Linux reload authority", async (t) => {
  const f = await windowsFixture(t);
  delete f.binding.reloadService;
  const report = await preflightPinnedDeployment(f.options());
  assert.equal(report.ready, true);
  assert.ok(report.diagnostics.some(({ code }) => code === "material_service_listener_present"));
  assert.ok(!report.diagnostics.some(({ code }) => code === "material_reload_allowlist"));
});

test("Store-only gate rejects the proposed local binding on an unqualified runtime", (t) => {
  t.mock.method(require("../capabilities/store-platform"), "isNativeWindowsAmd64", () => false);
  const id="12345678-1234-4234-8234-123456789abc";
  const intent={bindingId:id,groupId:"group",generation:1,materialStoreRef:"store",deploymentProfileRef:"profile",profileRevision:1,authorizationRevision:1,verificationPolicy:"installed",connector:"windows-material-store-only-v1"};
  const binding={workspaceId:"workspace",groupId:"group",agentId:"agent",materialStoreRef:"store",deploymentProfileRef:"profile",profileRevision:1,authorizationRevision:1,verificationPolicy:"installed",connector:intent.connector,serviceAccountSids:[],probes:[],target:{type:"windows-cert-store",reference:id,store:"My"}};
  const {resolveBindingPolicy}=require("./lifecycle");
  assert.throws(()=>resolveBindingPolicy({workspaceId:"workspace",agentId:"agent",materialDeployment:intent},{[id]:binding},{checkTargetScope:()=>({allowed:true})},{platform:"win32"}),{code:"material_windows_policy_denied"});
});

async function storeOnlyFixture(t) {
  const f = await fixture(t, "win32");
  const connectorId = "windows-material-store-only-v1";
  const capabilities = require("../capabilities");
  const platform = require("../capabilities/store-platform");
  const manifest = path.join(f.directory, "store-only-qualification.cjs");
  fs.writeFileSync(manifest, `module.exports = { qualified: [${JSON.stringify(connectorId)}] };`);
  t.mock.method(platform, "isNativeWindowsAmd64", () => true);
  capabilities._setManifestModulePathForTests(manifest);
  t.after(() => capabilities._setManifestModulePathForTests(null));
  Object.assign(f.binding, { connector: connectorId, verificationPolicy: "installed", serviceAccountSids: [],
    target: { type: "windows-cert-store", reference: f.bindingId, store: "My" }, probes: [] });
  delete f.binding.reloadService;
  return { ...f, connectorId };
}

test("Store-only installs and reconciles the pinned material without an IIS operation", async t => {
  const f = await storeOnlyFixture(t);
  const { connectorId } = f;
  const effects = [];
  let loseResult = false;
  const native = {
    withLock: work => work(),
    import: async bundle => {
      assert.equal(bundle.fingerprintSha256, f.bundle.fingerprintSha256);
      assert.equal(readRecord(f.record).uncertain, true);
      effects.push("import");
      if (loseResult) throw new Error("Fixture interrupted after import");
    },
    verify: async () => { effects.push("verify"); return true; },
    activate: async () => assert.fail("Store-only must never activate IIS"),
  };
  function options(generation, verificationOnly = false) {
    const value = f.options({ generation, verificationOnly, windowsConnector: native, intent: { connector: connectorId } });
    value.job.jobId = crypto.randomUUID();
    return value;
  }
  const installed = await executePinnedDeployment(options(1));
  assert.equal(installed.status, "succeeded");
  for (const [key, value] of Object.entries({ installed: true, bound: false, servedVerified: false, trustValidated: false }))
    assert.equal(installed.deploymentReceipt[key], value);
  assert.equal((await executePinnedDeployment(options(2, true))).status, "succeeded");
  loseResult = true;
  const interrupted = options(3);
  assert.equal((await executePinnedDeployment(interrupted)).status, "orphaned_unknown_effect");
  await assert.rejects(() => executePinnedDeployment(interrupted), { code: "material_binding_uncertain" });
  const result = await reconcilePinnedDeployment({ ...interrupted, originalJobId: interrupted.job.jobId });
  assert.equal(result.reconciled, true);
  assert.equal(readRecord(f.record).uncertain, false);
  assert.deepEqual(effects, ["import", "verify", "verify", "import", "verify"]);
});

// The real connector, with its Windows helper replaced by a small store model.
// "ending" is how the next import ends; "certificate" and "key" are what it left.
async function storeOnlyModel(t) {
  const f = await storeOnlyFixture(t);
  const store = { ending: "imported", certificate: false, key: false, unreadable: false, operations: [] };
  const failed = Object.assign(new Error("Command failed"), { code: 1, killed: false, signal: null });
  const stopped = Object.assign(new Error("Command failed"), { code: null, killed: true, signal: "SIGTERM" });
  const connector = require("../windows-material/store-only-connector").createStoreOnlyConnector({
    binding: f.binding,
    stateDir: path.join(f.directory, "state"),
    io: { protectDirectory: directory => fs.mkdirSync(directory, { recursive: true }),
      writeProtectedJson: (file, value) => fs.writeFileSync(file, JSON.stringify(value)), readProtectedFile: file => fs.readFileSync(file) },
    lockFactory: () => ({ run: work => work(), release: () => {} }),
    execFileImpl: (_file, args, _options, done) => {
      const input = JSON.parse(fs.readFileSync(args.at(-1)));
      store.operations.push(input.operation);
      if (input.operation === "import") {
        if (store.ending === "stopped") return done(stopped, "");
        if (store.ending === "failed") return done(failed, "");
        store.certificate = store.key = true;
      }
      if (input.operation === "absent") {
        assert.deepEqual([input.pfx, input.password], [undefined, undefined]);
        assert.equal(crypto.createHash("sha256").update(Buffer.from(input.certificate, "base64")).digest("hex"), f.bundle.fingerprintSha256);
        if (store.unreadable || store.certificate || store.key) return done(failed, "");
      }
      if (input.operation === "verify" && !(store.certificate && store.key)) return done(failed, "");
      done(null, '{"ok":true}');
    },
  });
  const options = generation => {
    const value = f.options({ generation, windowsConnector: connector, intent: { connector: f.connectorId } });
    value.job.jobId = crypto.randomUUID();
    return value;
  };
  return { ...f, store, options };
}

for (const deployedBefore of [false, true]) test(`Store-only failed import retains its own proof ${deployedBefore ? "after a prior deployment" : "on the first deployment"}`, async t => {
  const f = await storeOnlyModel(t);
  if (deployedBefore) {
    assert.equal((await executePinnedDeployment(f.options(1))).status, "succeeded");
    Object.assign(f.store, { certificate: false, key: false });
  }
  const before = deployedBefore ? readRecord(f.record) : null;
  f.store.ending = "failed";
  const job = f.options(2), result = await executePinnedDeployment(job);
  assert.equal(result.status, "failed");
  assert.equal(result.errorMessage, "material_windows_import_failed");
  assert.equal(result.deploymentReceipt.installed, false);
  const saved = readRecord(f.record);
  assert.equal(saved.uncertain, false);
  assert.equal(saved.installed, false);
  assert.equal(saved.originalJobId, job.job.jobId);
  assert.equal(saved.intentHash.length, 64);
  if (deployedBefore) {
    assert.ok(saved.generation > before.generation);
    await assert.rejects(() => executePinnedDeployment(f.options(1)), { code: "material_stale_generation" });
  }
  const inspected = await reconcilePinnedDeployment({ ...job, originalJobId: job.job.jobId });
  assert.equal(inspected.installed, false);
  assert.equal(inspected.generation, job.job.materialDeployment.generation);
  f.store.ending = "imported";
  // A restart before result acknowledgement leaves the job marker in place.
  assert.equal((await executePinnedDeployment({ ...job, recoveryOnly: true })).status, "succeeded");
  assert.equal(readRecord(f.record).uncertain, false);
});

for (const [name, ending, left] of [
  ["left a private key", "failed", { key: true }],
  ["left a certificate", "failed", { certificate: true }],
  ["cannot be checked", "failed", { unreadable: true }],
  ["was stopped before it ended", "stopped", {}],
]) test(`Store-only destination stays blocked when the failed import ${name}`, async t => {
  const f = await storeOnlyModel(t), job = f.options(1);
  Object.assign(f.store, left, { ending });
  assert.equal((await executePinnedDeployment(job)).status, "orphaned_unknown_effect");
  assert.equal(readRecord(f.record).uncertain, true);
  f.store.ending = "imported";
  await assert.rejects(() => executePinnedDeployment(job), { code: "material_binding_uncertain" });
  if (ending === "failed") {
    await assert.rejects(() => reconcilePinnedDeployment(job), { code: "material_windows_verify_failed" });
    assert.equal(readRecord(f.record).uncertain, true);
  }
});

test("Store-only admission failure restores the previous journal before import", async t => {
  const f = await storeOnlyModel(t);
  const job = f.options(2);
  const failAdmission = () => { throw Object.assign(new Error("lease"), { code: "material_lease_unavailable" }); };
  assert.equal((await executePinnedDeployment({ ...job, onBeforeMutation: failAdmission })).status, "failed");
  assert.equal(fs.existsSync(f.record), false);
  assert.equal((await executePinnedDeployment(f.options(1))).status, "succeeded");
  const before = readRecord(f.record);
  assert.equal((await executePinnedDeployment({ ...job, onBeforeMutation: failAdmission })).status, "failed");
  assert.deepEqual(readRecord(f.record), before);
});

test("Store-only absence cannot replace a confirmed installation for the same job", async t => {
  const f = await storeOnlyModel(t), job = f.options(1);
  assert.equal((await executePinnedDeployment(job)).status, "succeeded");
  const before = readRecord(f.record);
  Object.assign(f.store, { certificate: false, key: false, ending: "failed" });
  assert.equal((await executePinnedDeployment(job)).status, "failed");
  assert.deepEqual(readRecord(f.record), before);
  await assert.rejects(() => reconcilePinnedDeployment({ ...job, originalJobId: job.job.jobId }),
    { code: "material_windows_verify_failed" });
});

test("Store-only preflight accepts the public connector and still checks the local policy", async t => {
  const f = await storeOnlyModel(t), options = f.options(1);
  const { readPublicPreflightIntent } = require("../../bin/preflight-material-binding");
  const file = path.join(f.directory, "download.json");
  const intent = { ...options.job.materialDeployment };
  delete intent.workspaceId;
  writeProtectedJson(file, intent);
  options.job.materialDeployment = readPublicPreflightIntent(file, f.bindingId);
  assert.equal(options.job.materialDeployment.connector, f.connectorId);
  assert.equal((await preflightPinnedDeployment(options)).ready, true);
  delete options.job.materialDeployment.connector;
  assert.equal((await preflightPinnedDeployment(options)).ready, false);
  assert.deepEqual(f.store.operations, []);
});

test("Store-only recovery does not release a previously confirmed installation that disappeared", async t => {
  const f = await storeOnlyModel(t), job = f.options(1);
  f.store.ending = "stopped";
  assert.equal((await executePinnedDeployment(job)).status, "orphaned_unknown_effect");
  assert.equal((await reconcilePinnedDeployment(job)).installed, false);
  Object.assign(f.store, { certificate: true, key: true });
  assert.equal((await reconcilePinnedDeployment(job)).reconciled, true);
  assert.equal(readRecord(f.record).installed, undefined);
  Object.assign(f.store, { certificate: false, key: false });
  await assert.rejects(() => reconcilePinnedDeployment(job), { code: "material_windows_verify_failed" });
});

test("Store-only recovery releases a destination that received nothing", async t => {
  const f = await storeOnlyModel(t), job = f.options(2), originalJobId = job.job.jobId;
  f.store.ending = "stopped";
  assert.equal((await executePinnedDeployment(job)).status, "orphaned_unknown_effect");
  let live = false;
  const recovery = { ...job, originalJobId, checkLease: async () => { if (!live) throw Object.assign(new Error("lease"), { code: "material_lease_unavailable" }); } };
  await assert.rejects(() => reconcilePinnedDeployment(recovery), { code: "material_lease_unavailable" });
  assert.equal(readRecord(f.record).uncertain, true);
  live = true;
  const observed = await reconcilePinnedDeployment(recovery);
  assert.equal(observed.installed, false);
  assert.equal(observed.fingerprintSha256, f.bundle.fingerprintSha256);
  assert.equal(readRecord(f.record).uncertain, false);
  const released = { reconciled: true, installed: false, bindingId: f.bindingId, generation: 2 };
  assert.deepEqual(await reconcilePinnedDeployment(job), released);
  assert.ok(!f.store.operations.slice(1).includes("import"), "Recovery only reads the store");
  // Older generations stay refused, and the original job can be retried.
  await assert.rejects(() => executePinnedDeployment(f.options(1)), { code: "material_stale_generation" });
  f.store.ending = "imported";
  assert.equal((await executePinnedDeployment(job)).status, "succeeded");
  assert.equal(readRecord(f.record).installed, undefined);
  // An installed certificate that disappears later is not a failed import.
  Object.assign(f.store, { certificate: false, key: false });
  await assert.rejects(() => reconcilePinnedDeployment(job), { code: "material_windows_verify_failed" });
});

for (const command of ["reconcile", "preflight"]) test(`the local ${command} command accepts a configuration without a policy block, as the agent does`, t => {
  const stateDir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "tt-local-command-")), "state"), bindingId = crypto.randomUUID();
  t.after(() => fs.rmSync(path.dirname(stateDir), { recursive: true, force: true }));
  protectDirectory(stateDir);
  writeProtectedJson(path.join(stateDir, "config.json"), { serverUrl: "https://tokentimer.example.test", workspaceId: crypto.randomUUID(),
    agentId: "store-agent", execution: { enabled: true, dryRun: false }, materialBindings: { [bindingId]: {} } });
  writeProtectedJson(path.join(stateDir, "material-bindings", `${bindingId}.json`), { intent: { workspaceId: crypto.randomUUID(), bindingId } });
  const result = require("node:child_process").spawnSync(process.execPath, [path.join(__dirname, `../../bin/${command}-material-binding.js`), bindingId],
    { encoding: "utf8", windowsHide: true, timeout: 60000, env: { ...process.env, TOKENTIMER_AGENT_CONFIG_DIR: stateDir } });
  // This destination is incomplete, so the command must reach that check.
  assert.match(result.stdout + result.stderr, /material_binding_policy_denied/);
});

test("a rejected Store read or certificate check fails before preparing the Windows import", async t => {
  const f = await storeOnlyFixture(t);
  const options = f.options({
    intent: { connector: f.connectorId },
    windowsConnector: { withLock: () => assert.fail("must not enter the Store") },
    onBeforeMutation: () => assert.fail("must not mark an import"),
  });
  const store = options.stores.customer;
  const scope = store.groups[f.ids.groupId];
  const initial = { ...scope };
  const token = store.tokenFile;
  let status = 200;
  f.server.prependListener("request", (request, response) => { response.statusCode = status; });
  for (const [mode, code] of [
    [401, "material_auth_denied"],
    [403, "material_auth_denied"],
    [503, "material_store_unavailable"],
    ["missing token", "material_auth_unavailable"],
    ["names", "material_bundle_invalid"],
    ["key", "material_bundle_invalid"],
  ]) {
    status = typeof mode === "number" ? mode : 200;
    store.tokenFile = mode === "missing token" ? token + ".missing" : token;
    scope.sans = mode === "names" ? ["different.example.test"] : initial.sans;
    scope.keyAlgorithm = mode === "key" ? (initial.keyAlgorithm === "ec" ? "rsa" : "ec") : initial.keyAlgorithm;
    assert.deepEqual(await executePinnedDeployment(options), { status: "failed", errorMessage: code });
    assert.equal(fs.existsSync(f.record), false);
  }
});

test("a denied read cannot clear an earlier import or a recovery fence", async t => {
  const f = await storeOnlyFixture(t);
  const options = f.options({
    intent: { connector: f.connectorId },
    windowsConnector: { withLock: work => work(), import: () => Promise.resolve(), verify: () => Promise.resolve(true) },
  });
  options.job.jobId = crypto.randomUUID();
  assert.equal((await executePinnedDeployment(options)).status, "succeeded");
  const before = readRecord(f.record);
  options.stores.customer.tokenFile += ".missing";
  await assert.rejects(executePinnedDeployment(options), { code: "material_auth_unavailable" });
  options.job.materialDeployment.generation += 1;
  options.recoveryOnly = true;
  await assert.rejects(executePinnedDeployment(options), { code: "material_auth_unavailable" });
  assert.deepEqual(readRecord(f.record), before);
});

test("a matching error code after import still requires reconciliation", async t => {
  const f = await storeOnlyFixture(t);
  const options = f.options({
    intent: { connector: f.connectorId },
    windowsConnector: {
      withLock: work => work(),
      import: () => Promise.resolve(),
      verify: () => Promise.reject(Object.assign(new Error(), { code: "material_auth_denied" })),
    },
  });
  assert.equal((await executePinnedDeployment(options)).status, "orphaned_unknown_effect");
  assert.equal(readRecord(f.record).uncertain, true);
  await assert.rejects(executePinnedDeployment(options), { code: "material_binding_uncertain" });
});
