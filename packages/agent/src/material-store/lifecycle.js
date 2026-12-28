"use strict";
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const tls = require("node:tls");
const { createMaterialStore, readProtectedFile, writeProtectedFile, writeProtectedJson, protectDirectory, failure, UUID, sameSans, validateBundle, MAX_BINDING_JOURNAL_BYTES } = require("./index");
const { applyRestrictivePermissions } = require("../platform");
const { fsyncDirectorySync } = require("../platform/durability");
const { deployCertificateAndKey } = require("../deploy");
const { canonicalizeJobPayload } = require("../signing");
const {validateActivationPolicy,activationDecision}=require("../../vendor/contracts/activation-calendar.cjs");
const { providerOf } = require("../../vendor/contracts/material-provider.cjs");

// Locks are never stolen on elapsed time: DNS/ACME/device operations can still
// be active after an arbitrary TTL. A crashed process requires reconciliation.
async function withMaterialLock(directory, key, task) {
  protectDirectory(directory);
  const lock = path.join(directory, `${crypto.createHash("sha256").update(key).digest("hex")}.lock`);
  let fd;
  try { fd = fs.openSync(lock, "wx", 0o600); }
  catch { throw failure("material_binding_locked"); }
  try {
    applyRestrictivePermissions(lock);
    fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, createdAt: new Date().toISOString() }));
    fs.fsyncSync(fd);
    return await task();
  } finally {
    fs.closeSync(fd);
    fs.unlinkSync(lock);
  }
}

function intentFromJob(job) {
  const destination = job.publication || job.materialDeployment;
  if (!destination) throw failure("material_intent_invalid");
  return { ...destination, workspaceId: job.workspaceId };
}

// A deploy that stops before touching the destination files leaves nothing
// ambiguous behind. A failed write is only clean once the rollback restored the
// previous pair; otherwise the host state cannot be proven.
const DEPLOY_STAGES_BEFORE_WRITE = new Set(["validate", "realpath", "realpath-policy",
  "read-key", "read-existing", "backup", "permissions"]);
function deployWroteNothing(result) {
  return DEPLOY_STAGES_BEFORE_WRITE.has(result?.stage) ||
    (result?.stage === "write" && result.rolledBack === true);
}

function withPublicationSession(options, task) {
  const { job, stateDir } = options;
  const group = `issuer:${job.workspaceId}:${job.publication.groupId}`;
  // A new owner must read the previous owner's final checkpoint under the lock.
  return withMaterialLock(path.join(stateDir, "material-locks"), group,
    () => task(publicationSession(options)));
}

function publicationSession({ job, stores, stateDir, keysDir, fixtureLoopbackHttp = false }) {
  // Both directories are authoritative customer-local execution configuration.
  // Never resolve custody paths from control-plane payload fields.
  if (typeof keysDir !== "string" || !path.isAbsolute(keysDir)) throw failure("material_local_path_invalid");
  const intent = intentFromJob(job);
  const store = createMaterialStore(stores, intent, { fixtureLoopbackHttp });
  const scope = store.scope;
  if (scope.issuerAgentId !== job.agentId || scope.issuanceProfileRef !== intent.issuanceProfileRef ||
    scope.profileRevision !== intent.profileRevision || scope.caEndpoint !== job.caEndpoint ||
    scope.dnsProvider !== job.dnsProvider || scope.dnsZone !== job.dnsZone ||
    !sameSans(scope.sans, job.sans) || scope.keyAlgorithm !== (job.keyAlgorithm === "ecdsa" ? "ec" : job.keyAlgorithm)) throw failure("material_issuer_policy_denied");
  const directory = path.join(stateDir, "material-artifacts", intent.workspaceId, intent.groupId, intent.materialVersionId);
  const bundleFile = path.join(directory, "bundle.json");
  const checkpointFile = path.join(directory, "checkpoint.json");
  protectDirectory(directory);
  let keyRotated = null;
  let writeAttempted = false;
  let rotationFile = null;

  function isRotationFile(name) {
    if (typeof name !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(job.certificateId || "")) return false;
    const prefix = `.${job.certificateId}.key.pem.staging-`;
    return name.startsWith(prefix) && /^\d+-[0-9a-f]{12}$/.test(name.slice(prefix.length));
  }

  if (fs.existsSync(checkpointFile)) {
    const saved = JSON.parse(readProtectedFile(checkpointFile, 16384));
    if (saved.jobId !== job.jobId || saved.materialVersionId !== intent.materialVersionId || saved.groupId !== intent.groupId) throw failure("material_staging_invalid");
    if (typeof saved.keyRotated === "boolean") keyRotated = saved.keyRotated;
    if (saved.rotationFile != null) {
      if (keyRotated !== true || !isRotationFile(saved.rotationFile)) throw failure("material_staging_invalid");
      rotationFile = saved.rotationFile;
    }
    // Older KV v2 stages did not record whether the request reached the provider.
    // A saved stage can only recover from an exact provider read in that case.
    const legacyKvStage = providerOf(intent) !== "azure-key-vault" &&
      saved.phase === "validated_staging" && saved.writeAttemptTracked !== true;
    writeAttempted = saved.writeAttempted === true || saved.phase === "published" || legacyKvStage;
  }

  function checkpoint(phase) {
    // Metadata journal and key-bearing artifacts are deliberately separate.
    writeProtectedJson(checkpointFile, { schemaVersion: 1, jobId: job.jobId,
      groupId: intent.groupId, materialVersionId: intent.materialVersionId, phase, keyRotated,
      writeAttempted, writeAttemptTracked: true, ...(rotationFile ? { rotationFile } : {}) });
  }

  function removeBundledRotationCopy(bundle) {
    if (!rotationFile) return;
    const file = path.join(keysDir, rotationFile);
    try {
      if (readProtectedFile(file) !== bundle.privateKeyPem) throw failure("material_staging_invalid");
      fs.unlinkSync(file);
    } catch (error) {
      if (error.code !== "ENOENT") throw failure("material_staging_invalid");
    }
    fsyncDirectorySync(keysDir);
    rotationFile = null;
  }

  async function publish(bundle, checkLease) {
    validateBundle(bundle, intent, scope);
    writeProtectedJson(bundleFile, bundle);
    // The durable bundle now owns the key even when the provider write fails.
    removeBundledRotationCopy(bundle);
    checkpoint("validated_staging");
    await checkLease();
    const receipt = await store.publish(bundle, { writeAttempted, beforeWrite: () => {
      writeAttempted = true;
      checkpoint("publication_started");
    }, writeRejected: () => { writeAttempted=false;checkpoint("validated_staging"); } });
    checkpoint("published");
    await checkLease();
    // Keep the issuer's local reuse key consistent after rotation and after
    // recovery. This protected customer-side copy never enters job metadata.
    if (/^[A-Za-z0-9_.:-]{1,128}$/.test(job.certificateId || "")) {
      writeProtectedFile(path.join(keysDir,`${job.certificateId}.key.pem`),bundle.privateKeyPem);
    }
    return { status: "succeeded", keyRotated, errorMessage: null,
      publicationReceipt: receipt, publicationCertificatePem: bundle.certificatePem };
  }
  function stage(certificatePem, privateKeyPem, fingerprintSha256, rotated = null, stagedRotationPath = null) {
    const bundle = { schemaVersion: 1, workspaceId: intent.workspaceId, groupId: intent.groupId,
      materialVersionId: intent.materialVersionId, certificatePem, privateKeyPem, fingerprintSha256, sans: scope.sans };
    validateBundle(bundle, intent, scope);
    keyRotated = typeof rotated === "boolean" ? rotated : null;
    if (stagedRotationPath !== null) {
      const basename = path.basename(stagedRotationPath);
      if (keyRotated !== true || !isRotationFile(basename) || !path.isAbsolute(stagedRotationPath) ||
          path.dirname(path.resolve(stagedRotationPath)) !== path.resolve(keysDir)) throw failure("material_staging_invalid");
      rotationFile = basename;
      // Store the cleanup reference before writing the bundle so a crash in
      // between can recover when, and only when, a matching bundle exists.
      checkpoint("issuance_started");
    }
    writeProtectedJson(bundleFile, bundle);
    checkpoint("validated_staging");
  }
  async function recover(checkLease) {
    if (fs.existsSync(bundleFile)) {
      let bundle;
      try { bundle = JSON.parse(readProtectedFile(bundleFile)); }
      catch { throw failure("material_staging_invalid"); }
      return publish(bundle, checkLease);
    }
    // Deterministic remote reconciliation happens even when local artifacts
    // were lost. A new order is forbidden if an attempt had already started.
    await checkLease();
    try {
      const bundle = await store.recover();
      writeAttempted = true;
      return publish(bundle, checkLease);
    } catch (error) {
      if (error.code !== "material_version_unavailable") throw error;
    }
    if (fs.existsSync(checkpointFile)) throw failure("material_issuance_uncertain");
    return null;
  }
  return { directory, store, recover, publish, stage,
    start: () => checkpoint("issuance_started"),
    makeBundle: (certificatePem, privateKeyPem, fingerprintSha256) => ({ schemaVersion: 1,
      workspaceId: intent.workspaceId, groupId: intent.groupId, materialVersionId: intent.materialVersionId,
      certificatePem, privateKeyPem, fingerprintSha256, sans: scope.sans }) };
}

function probeListener(probe, fingerprintSha256, verificationPolicy) {
  if (!probe || typeof probe.dialAddress !== "string" || !Number.isInteger(probe.port) || probe.port < 1 || probe.port > 65535 ||
    typeof probe.sni !== "string" || !/^[a-z0-9.-]{1,253}$/i.test(probe.sni)) throw failure("material_probe_config_invalid");
  let ca;
  try { ca = probe.trustCaFile ? fs.readFileSync(probe.trustCaFile) : undefined; }
  catch { throw failure("material_probe_config_invalid"); }
  return new Promise((resolve) => {
    let socket;
    let settled = false;
    const timer = setTimeout(() => finish({ servedVerified: false, trustValidated: false }), 10000);
    function finish(value) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket?.destroy();
      resolve(value);
    }
    socket = tls.connect({ host: probe.dialAddress, port: probe.port, servername: probe.sni,
      ca, rejectUnauthorized: verificationPolicy === "trust" }, () => {
      const raw = socket.getPeerCertificate()?.raw;
      const actual = raw ? crypto.createHash("sha256").update(raw).digest("hex") : null;
      finish({ servedVerified: actual === fingerprintSha256,
        trustValidated: verificationPolicy === "trust" && socket.authorized && actual === fingerprintSha256,
        observedFingerprintSha256: actual });
    });
    socket.on("error", () => finish({ servedVerified: false, trustValidated: false }));
  });
}

function resolveBindingPolicy(job, bindings, policyEngine, { platform = process.platform } = {}) {
  const intent = intentFromJob(job);
  const binding = Object.hasOwn(bindings || {}, intent.bindingId) ? bindings[intent.bindingId] : null;
  const filesOnly = intent.verificationPolicy === "installed";
  if (!UUID.test(intent.bindingId) || !Number.isSafeInteger(intent.generation) || intent.generation < 1 ||
    !["installed", "served", "trust"].includes(intent.verificationPolicy) ||
    !binding || binding.workspaceId !== intent.workspaceId || binding.groupId !== intent.groupId ||
    binding.agentId !== job.agentId || binding.materialStoreRef !== intent.materialStoreRef ||
    binding.deploymentProfileRef !== intent.deploymentProfileRef || binding.profileRevision !== intent.profileRevision ||
    binding.authorizationRevision !== intent.authorizationRevision || binding.verificationPolicy !== intent.verificationPolicy ||
    !["endpoint","windows-iis","windows-cert-store"].includes(binding.target?.type)) throw failure("material_binding_policy_denied");
  // Platform qualification is independent of release capability advertisement.
  // Enforce before any lock, staging, provider read, native helper or reload.
  if (!(platform === "linux" && binding.target.type === "endpoint") &&
    !(platform === "win32" && ["windows-iis", "windows-cert-store"].includes(binding.target.type))) throw failure("material_platform_unqualified");
  if (binding.target.type === "windows-cert-store") {
    require("../windows-material/store-only-policy").validateStoreOnlyBinding(intent,binding,policyEngine);
  } else if (intent.connector !== undefined) throw failure("material_binding_policy_denied");
  // IIS always proves a binding and served TLS.
  if (filesOnly && binding.target.type === "windows-iis") throw failure("material_windows_policy_denied");
  if ((!filesOnly && (!Array.isArray(binding.probes) || binding.probes.length < 1 || binding.probes.length > 16)) ||
    (filesOnly && (binding.probes !== undefined && (!Array.isArray(binding.probes) || binding.probes.length !== 0) ||
      binding.reloadService !== undefined || binding.reloadCommandRefs !== undefined))) throw failure("material_binding_policy_denied");
  for (const probe of binding.probes || []) {
    if (!probe || typeof probe.dialAddress !== "string" || !probe.dialAddress || !Number.isInteger(probe.port) || probe.port < 1 || probe.port > 65535 ||
      typeof probe.sni !== "string" || !/^[a-z0-9.-]{1,253}$/i.test(probe.sni)) throw failure("material_probe_config_invalid");
  }
  if (intent.preparationOnly === true && (intent.verificationOnly === true ||
    intent.activationPolicy?.independentStaging !== true)) throw failure("material_staging_policy_denied");
  if (intent.activationPolicy?.independentStaging === true &&
    (binding.target.type !== "endpoint" || binding.independentStaging !== true)) throw failure("material_staging_policy_denied");
  if (intent.activationPolicy) {
    validateActivationPolicy(intent.activationPolicy);
    const localMethod = binding.target.type === "windows-iis" ? (binding.activationMode || "rebind")
      : binding.activationMethod || (filesOnly ? "none" : "reload");
    const supported = binding.target.type === "windows-iis" ? ["rebind"]
      : ["none", "reload", ...(intent.verificationOnly === true ? ["manual"] : [])];
    if (intent.activationPolicy.method !== localMethod || !supported.includes(localMethod)) throw failure("material_activation_policy_denied");
  }
  if (binding.target.type === "windows-cert-store") return { intent,binding };
  if (binding.target.type === "windows-iis") {
    require("../windows-material").validateWindowsBinding(binding,policyEngine);
    return { intent,binding };
  }
  if (typeof binding.target.certPath !== "string" || typeof binding.target.keyPath !== "string") throw failure("material_binding_policy_denied");
  // Destination/reload/probes all come from approved local configuration.
  for (const file of [binding.target.certPath, binding.target.keyPath, binding.target.chainPath].filter(Boolean)) {
    if (!policyEngine.checkPath(file).allowed) throw failure("material_destination_denied");
  }
  return { intent,binding };
}

// A successful file install is a read-back statement about customer-local
// files, never a statement about a listener. Do not follow a substituted link
// or read outside the same allowlisted roots used by the writer.
function installedPairMatches(binding, policyEngine, fingerprintSha256, bundle = null) {
  const readPublic = file => {
    const stat = fs.lstatSync(file);
    const real = fs.realpathSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 256 * 1024 ||
      !policyEngine.checkPath(real)?.allowed) throw failure("material_install_readback_failed");
    const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try {
      const opened = fs.fstatSync(fd);
      if (opened.ino !== stat.ino || opened.dev !== stat.dev || opened.size > 256 * 1024) throw failure("material_install_readback_failed");
      return fs.readFileSync(fd, "utf8");
    } finally { fs.closeSync(fd); }
  };
  const certPem = readPublic(binding.target.certPath);
  const realKey = fs.realpathSync(binding.target.keyPath);
  if (!policyEngine.checkPath(realKey)?.allowed) throw failure("material_install_readback_failed");
  const cert = new crypto.X509Certificate(certPem);
  const key = crypto.createPrivateKey(readProtectedFile(binding.target.keyPath));
  if (!cert.checkPrivateKey(key) || crypto.createHash("sha256").update(cert.raw).digest("hex") !== fingerprintSha256) return false;
  const chainPem = binding.target.chainPath ? readPublic(binding.target.chainPath) : "";
  if (bundle) {
    const certificates = pem => {
      const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
      if (!blocks?.length || pem.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, "").trim())
        throw failure("material_install_readback_failed");
      return blocks.map(block => crypto.createHash("sha256").update(new crypto.X509Certificate(block).raw).digest("hex"));
    };
    // Compare every installed chain certificate as well as the leaf/key pair.
    if (JSON.stringify(certificates(certPem + "\n" + chainPem)) !== JSON.stringify(certificates(bundle.certificatePem))) return false;
  }
  return true;
}

function deploymentIntentHash(intent) {
  // Preparation and activation are separate signed jobs for one frozen scope.
  // The phase alone is excluded from their customer-local generation identity.
  const copy = { ...intent };
  delete copy.preparationOnly;
  return crypto.createHash("sha256").update(canonicalizeJobPayload(copy)).digest("hex");
}

async function executePinnedDeployment({ job, stores, bindings, stateDir, policyEngine, checkLease, reload, recoveryOnly = false, fixtureLoopbackHttp = false, onBeforeMutation = () => {}, windowsConnector, signal: jobSignal, platform = process.platform, now = Date.now }) {
  const { intent,binding } = resolveBindingPolicy(job,bindings,policyEngine,{platform});
  const store = createMaterialStore(stores, intent, { fixtureLoopbackHttp });
  const locks = path.join(stateDir, "material-locks");
  const record = path.join(stateDir, "material-bindings", `${intent.bindingId}.json`);
  const hash = deploymentIntentHash(intent);
  async function activationAdmission(signal = jobSignal) {
    await checkLease();
    signal?.throwIfAborted();
    if (!activationDecision(intent.activationPolicy, now()).allowed) throw failure("material_maintenance_window_closed");
  }
  return withMaterialLock(locks, `binding:${intent.workspaceId}:${intent.bindingId}`, async () => {
    let previous = null;
    if (fs.existsSync(record)) {
      try { previous = JSON.parse(readProtectedFile(record, MAX_BINDING_JOURNAL_BYTES)); }
      catch { throw failure("material_binding_state_invalid"); }
      if (previous.generation > intent.generation || (previous.generation === intent.generation && previous.intentHash !== hash)) throw failure("material_stale_generation");
      if (previous.uncertain) throw failure("material_binding_uncertain");
    }
    if (recoveryOnly && !previous && intent.preparationOnly !== true) throw failure("material_binding_uncertain");
    if(intent.verificationOnly!==true && intent.preparationOnly!==true && !activationDecision(intent.activationPolicy, now()).allowed)throw failure("material_maintenance_window_closed");
    // Preparation may run outside a window but never outside approval validity.
    if (intent.preparationOnly === true && intent.activationPolicy.validUntil &&
      now() >= Date.parse(intent.activationPolicy.validUntil)) throw failure("material_activation_authorization_expired");
    await checkLease();
    let bundle, facts, certificate;
    try {
      bundle = await store.fetch(intent.providerVersion);
      facts = validateBundle(bundle, intent, store.scope);
      certificate = new crypto.X509Certificate(bundle.certificatePem);
      if ((binding.probes || []).some(probe => !certificate.checkHost(probe.sni, { subject: "never" }))) throw failure("material_probe_identity_mismatch");
    } catch (error) {
      // Only a new generation can fail here without a possible earlier write.
      // Keep this boundary before any staging, import or destination change.
      if (!recoveryOnly && !jobSignal?.aborted && (!previous || previous.generation < intent.generation) && [
        "material_auth_unavailable", "material_auth_denied", "material_store_unavailable",
        "material_provider_version_invalid", "material_version_unavailable", "material_response_invalid",
        "material_response_too_large", "material_bundle_invalid", "material_fingerprint_mismatch",
        "material_probe_identity_mismatch",
      ].includes(error.code)) return { status: "failed", errorMessage: error.code };
      throw error;
    }
    if (intent.activationPolicy?.independentStaging === true && intent.verificationOnly !== true) {
      const directory = path.join(stateDir, "material-consumer-staging", intent.bindingId, String(intent.generation));
      const stagedFile = path.join(directory, "bundle.json"), metadataFile = path.join(directory, "stage.json");
      if (fs.existsSync(metadataFile)) {
        const metadata = JSON.parse(readProtectedFile(metadataFile, 16384));
        if (metadata.intentHash !== hash) throw failure("material_staging_invalid");
        if (fs.existsSync(stagedFile)) {
          const staged = JSON.parse(readProtectedFile(stagedFile));
          validateBundle(staged, intent, store.scope);
          if (canonicalizeJobPayload(staged) !== canonicalizeJobPayload(bundle)) throw failure("material_staging_invalid");
        } else if (intent.preparationOnly !== true) throw failure("material_staging_unavailable");
      } else if (intent.preparationOnly !== true) throw failure("material_staging_unavailable");
      if (intent.preparationOnly === true) {
        await checkLease();
        jobSignal?.throwIfAborted();
        if (intent.activationPolicy.validUntil && now() >= Date.parse(intent.activationPolicy.validUntil))
          throw failure("material_activation_authorization_expired");
        // No live destination or service is touched. Persist the generation
        // fence before key-bearing preparation; retries recover this same scope.
        const recordPreparation = !previous || previous.generation < intent.generation || previous.phase === "staged" || previous.phase === "preparing";
        if (recordPreparation)
          writeProtectedJson(record, { generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,phase:"preparing",uncertain:false });
        onBeforeMutation("material_consumer_staging");
        writeProtectedJson(metadataFile, { intentHash:hash,materialVersionId:intent.materialVersionId,generation:intent.generation });
        writeProtectedJson(stagedFile, bundle);
        await checkLease();
        jobSignal?.throwIfAborted();
        const receipt = {schemaVersion:1,workspaceId:intent.workspaceId,groupId:intent.groupId,bindingId:intent.bindingId,
          materialVersionId:intent.materialVersionId,generation:intent.generation,fetched:true,staged:true,installed:false,
          bound:false,servedVerified:false,trustValidated:false,...facts,observedAt:new Date(now()).toISOString()};
        if (recordPreparation)
          writeProtectedJson(record, {generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,phase:"staged",uncertain:false,receipt});
        return {status:"succeeded",deploymentReceipt:receipt,errorMessage:null};
      }
    }
    if (binding.target.type === "windows-cert-store") {
      require("../windows-material").validateWindowsKey(certificate.publicKey);
      const connector = windowsConnector || require("../windows-material/store-only-connector").createStoreOnlyConnector({binding,stateDir});
      return connector.withLock(async lockSignal => {
        const signal=jobSignal&&lockSignal?AbortSignal.any([jobSignal,lockSignal]):jobSignal||lockSignal;
        const receipt={schemaVersion:1,workspaceId:intent.workspaceId,groupId:intent.groupId,bindingId:intent.bindingId,
          materialVersionId:intent.materialVersionId,generation:intent.generation,fetched:true,installed:false,bound:false,
          servedVerified:false,trustValidated:false,...facts,observedAt:new Date().toISOString()};
        let prepared=false,mutated=false;
        try {
          await checkLease(); signal?.throwIfAborted();
          if (intent.verificationOnly !== true) {
            writeProtectedJson(record,{generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,uncertain:true,certificatePem:bundle.certificatePem});
            prepared=true; onBeforeMutation("material_windows_store_import");
            await activationAdmission(signal); mutated=true;
            await connector.import(bundle,signal);
          }
          receipt.installed=await connector.verify(bundle,signal)===true;
          if (!receipt.installed) throw failure("material_install_readback_failed");
          await checkLease(); signal?.throwIfAborted();
          writeProtectedJson(record,{generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,uncertain:false,receipt,certificatePem:bundle.certificatePem});
          return {status:"succeeded",deploymentReceipt:receipt,errorMessage:null};
        } catch(error) {
          if(error.nothingImported===true)mutated=false;
          if (prepared && !mutated) {
            // Preserve the exact failed attempt across lost acknowledgements.
            // A previous generation cannot prove this job, and absence must
            // never replace a confirmed installation for the same generation.
            if (error.nothingImported === true && (!previous || previous.generation < intent.generation)) {
              writeProtectedJson(record, {
                generation: intent.generation, intentHash: hash, intent, originalJobId: job.jobId,
                uncertain: false, installed: false, certificatePem: bundle.certificatePem,
              });
            } else if (previous) writeProtectedJson(record, previous);
            else fs.rmSync(record, { force: true });
          }
          return {status:mutated?"orphaned_unknown_effect":"failed",deploymentReceipt:receipt,
            errorMessage:/^material_[a-z_]+$/.test(error.code||"")?error.code:"material_windows_deployment_failed"};
        }
      });
    }
    if (binding.target.type === "windows-iis") {
      require("../windows-material").validateWindowsKey(certificate.publicKey);
      const connector = windowsConnector || require("../windows-material").createWindowsConnector({binding,stateDir});
      return connector.withLock(async lockSignal => {
        const signal=jobSignal&&lockSignal?AbortSignal.any([jobSignal,lockSignal]):jobSignal||lockSignal;
        signal?.throwIfAborted();
        const receipt = { schemaVersion:1,workspaceId:intent.workspaceId,groupId:intent.groupId,bindingId:intent.bindingId,
          materialVersionId:intent.materialVersionId,generation:intent.generation,fetched:true,installed:false,bound:false,
          servedVerified:false,trustValidated:false,...facts,observedAt:new Date().toISOString() };
        let mutated = false, prepared = false;
        try {
          await checkLease();
          await connector.preflight(signal);
          if (intent.verificationOnly !== true) {
            writeProtectedJson(record,{generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,uncertain:true,certificatePem:bundle.certificatePem});
            prepared=true;
            onBeforeMutation("material_windows_import");
            // Native preflight and protected journal writes can be slow.
            // Renew after them, immediately before starting the import.
            await activationAdmission(signal);
            mutated=true;
            await connector.import(bundle,signal);
            receipt.installed=true;
            await activationAdmission(signal);
            await connector.activate(bundle,signal);
          }
          const installed = await connector.verify(bundle,signal);
          receipt.installed=installed===true;
          receipt.bound=installed===true;
          if(!installed)throw failure("material_windows_binding_mismatch");
          await checkLease();
          const proofs=[];for(const probe of binding.probes)proofs.push(await probeListener(probe,facts.fingerprintSha256,binding.verificationPolicy));
          receipt.servedVerified=proofs.every(proof=>proof.servedVerified);
          receipt.trustValidated=proofs.every(proof=>proof.trustValidated);
          receipt.observedAt=new Date().toISOString();
          if(!receipt.servedVerified || binding.verificationPolicy==="trust"&&!receipt.trustValidated)throw failure("material_service_verification_failed");
          await checkLease();
          writeProtectedJson(record,{generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,uncertain:false,receipt,certificatePem:bundle.certificatePem});
          return {status:"succeeded",deploymentReceipt:receipt,errorMessage:null};
        } catch(error) {
          if(prepared && !mutated) {
            if(previous)writeProtectedJson(record,previous);
            else fs.rmSync(record,{force:true});
          }
          if(intent.verificationOnly===true && !mutated)writeProtectedJson(record,{generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,uncertain:false,receipt,certificatePem:bundle.certificatePem});
          return {status:mutated?"orphaned_unknown_effect":"failed",deploymentReceipt:receipt,
            errorMessage:/^material_[a-z_]+$/.test(error.code||"")?error.code:"material_windows_deployment_failed"};
        }
      });
    }
    if (intent.verificationOnly === true) {
      const receipt={schemaVersion:1,workspaceId:intent.workspaceId,groupId:intent.groupId,bindingId:intent.bindingId,
        materialVersionId:intent.materialVersionId,generation:intent.generation,fetched:true,installed:false,bound:false,
        servedVerified:false,trustValidated:false,...facts,observedAt:new Date().toISOString()};
      try {
        receipt.installed=installedPairMatches(binding,policyEngine,facts.fingerprintSha256,bundle);
        if (receipt.installed && binding.verificationPolicy !== "installed") {
          const probes=[];for(const p of binding.probes)probes.push(await probeListener(p,facts.fingerprintSha256,binding.verificationPolicy));
          receipt.servedVerified=probes.every(p=>p.servedVerified);receipt.trustValidated=probes.every(p=>p.trustValidated);
          receipt.bound=receipt.servedVerified;
        }
      } catch { /* Public failure code below; never return local file errors. */ }
      await checkLease();
      receipt.observedAt=new Date().toISOString();
      writeProtectedJson(record,{generation:intent.generation,intentHash:hash,intent,originalJobId:job.jobId,uncertain:false,receipt,certificatePem:bundle.certificatePem});
      const verified=binding.verificationPolicy === "installed" ? receipt.installed
        : receipt.servedVerified && (binding.verificationPolicy!=="trust" || receipt.trustValidated);
      return {status:verified?"succeeded":"failed",deploymentReceipt:receipt,errorMessage:verified?null:"material_drift_detected"};
    }
    const stageDir = path.join(stateDir, "material-consumer-staging", intent.bindingId);
    protectDirectory(stageDir);
    const privateKeyPath = path.join(stageDir, "key.pem");
    // A crash before the uncertain marker may leave only protected staging.
    // The binding lock and marker check above prove no live writer owns it.
    if (fs.existsSync(privateKeyPath)) { readProtectedFile(privateKeyPath); fs.unlinkSync(privateKeyPath); }
    const fd = fs.openSync(privateKeyPath, "wx", 0o600);
    try {
      applyRestrictivePermissions(privateKeyPath);
      fs.writeFileSync(fd, bundle.privateKeyPem);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    let mutated = false;
    const receipt = { schemaVersion: 1, workspaceId: intent.workspaceId, groupId: intent.groupId,
      bindingId: intent.bindingId, materialVersionId: intent.materialVersionId, generation: intent.generation,
      fetched: true, installed: false, bound: false, servedVerified: false, trustValidated: false,
      fingerprintSha256: facts.fingerprintSha256, validTo: facts.validTo,
      observedAt: new Date().toISOString() };
    try {
      await checkLease();
      writeProtectedJson(record, { generation: intent.generation, intentHash: hash, intent, originalJobId: job.jobId, uncertain: true, certificatePem: bundle.certificatePem });
      onBeforeMutation("material_filesystem_install");
      await activationAdmission();
      mutated = true;
      const blocks = bundle.certificatePem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
      const deployed = await deployCertificateAndKey({ target: binding.target,
        certificatePem: binding.target.chainPath ? `${blocks[0]}\n` : bundle.certificatePem,
        chainPem: binding.target.chainPath ? `${blocks.slice(1).join("\n")}\n` : undefined,
        privateKeyPath, retainPrivateKeyStaging: true, checkPath: (file) => policyEngine.checkPath(file) });
      if (!deployed.deployed && !(deployed.skipped && deployed.reason === "idempotent")) {
        // Nothing was written: drop the marker so the next job is not refused.
        if (deployWroteNothing(deployed)) {
          if (previous) writeProtectedJson(record, previous);
          else fs.rmSync(record, { force: true });
          mutated = false;
        }
        throw failure("material_install_failed");
      }
      if (!installedPairMatches(binding, policyEngine, facts.fingerprintSha256, bundle)) throw failure("material_install_readback_failed");
      receipt.installed = true;
      await checkLease();
      if (binding.verificationPolicy !== "installed") {
        await activationAdmission();
        if (typeof reload !== "function" || !(await reload(binding.reloadService, binding.reloadCommandRefs))) throw failure("material_reload_failed");
        receipt.bound = true;
        const probes = [];
        for (const probe of binding.probes) probes.push(await probeListener(probe, facts.fingerprintSha256, binding.verificationPolicy));
        receipt.servedVerified = probes.every((probe) => probe.servedVerified);
        receipt.trustValidated = probes.every((probe) => probe.trustValidated);
        if (!receipt.servedVerified || (binding.verificationPolicy === "trust" && !receipt.trustValidated)) throw failure("material_service_verification_failed");
      }
      receipt.observedAt = new Date().toISOString();
      await checkLease();
      writeProtectedJson(record, { generation: intent.generation, intentHash: hash, intent, originalJobId: job.jobId, uncertain: false, receipt, certificatePem: bundle.certificatePem });
      return { status: "succeeded", deploymentReceipt: receipt, errorMessage: null };
    } catch (error) {
      if (!mutated) {
        if (previous) writeProtectedJson(record, previous);
        else fs.rmSync(record, { force:true });
      }
      // Do not infer compensation or device state after lease/reload/probe failure.
      return { status: mutated ? "orphaned_unknown_effect" : "failed", deploymentReceipt: receipt,
        errorMessage: /^material_[a-z_]+$/.test(error.code || "") ? error.code : "material_deployment_failed" };
    } finally { fs.rmSync(privateKeyPath, { force: true }); }
  });
}

// Explicit customer-side reconciliation only: no install/reload and no server
// current-state promotion. Prove the installed pair and, for service policies,
// every configured TLS listener before clearing an uncertain local marker. The subsequent signed
// retry still needs a live claim and the original approved generation.
async function reconcilePinnedDeployment({ job,bindings,stateDir,policyEngine,windowsConnector,platform = process.platform,stores,fixtureLoopbackHttp = false,originalJobId,checkLease }) {
  if (originalJobId && typeof checkLease !== "function") throw failure("material_lease_unavailable");
  const { intent,binding }=resolveBindingPolicy(job,bindings,policyEngine,{platform});
  return withMaterialLock(path.join(stateDir,"material-locks"),`binding:${intent.workspaceId}:${intent.bindingId}`,async()=>{
    const record=path.join(stateDir,"material-bindings",`${intent.bindingId}.json`);
    let previous;
    try { previous=JSON.parse(readProtectedFile(record,MAX_BINDING_JOURNAL_BYTES)); }
    catch { throw failure("material_reconciliation_evidence_missing"); }
    if (originalJobId) {
      // Legacy journals predate the job identifier, but retain the complete
      // immutable intent for the unique rollout/binding phase. Hash-only or
      // replaced evidence never authorizes settling the original obligation.
      if (!previous.intent) throw failure("material_reconciliation_evidence_missing");
      if ((previous.originalJobId && previous.originalJobId !== originalJobId) ||
          canonicalizeJobPayload(previous.intent) !== canonicalizeJobPayload(intent))
        throw failure("material_reconciliation_evidence_mismatch");
    }
    const intentHash=deploymentIntentHash(intent);
    if(previous.generation!==intent.generation || previous.intentHash!==intentHash)throw failure("material_stale_generation");
    if (typeof checkLease === "function") await checkLease();
    async function complete(verified, updated) {
      // A fresh live claim may update local recovery metadata after proving
      // the original effect. No certificate, destination or service is changed.
      if (typeof checkLease === "function") await checkLease();
      writeProtectedJson(record,updated);
      return verified;
    }
    if (intent.preparationOnly !== true && ["preparing", "staged"].includes(previous.phase)) throw failure("material_reconciliation_mismatch");
    if (intent.preparationOnly === true) {
      if (!["preparing","staged"].includes(previous.phase) || previous.uncertain) throw failure("material_reconciliation_mismatch");
      const directory=path.join(stateDir,"material-consumer-staging",intent.bindingId,String(intent.generation));
      const metadata=JSON.parse(readProtectedFile(path.join(directory,"stage.json"),16384));
      const bundle=JSON.parse(readProtectedFile(path.join(directory,"bundle.json")));
      if(metadata.intentHash!==intentHash || !stores)throw failure("material_reconciliation_mismatch");
      const store=createMaterialStore(stores,intent,{fixtureLoopbackHttp});
      validateBundle(bundle,intent,store.scope);
      return complete({reconciled:true,staged:true,bindingId:intent.bindingId,generation:intent.generation,fingerprintSha256:intent.fingerprintSha256},
        {...previous,phase:"staged",reconciledAt:new Date().toISOString()});
    }
    if(binding.target.type==="windows-cert-store") {
      const certificatePem=previous.certificatePem;
      let certificate;
      try { certificate=new crypto.X509Certificate(certificatePem); } catch { throw failure("material_reconciliation_mismatch"); }
      if(crypto.createHash("sha256").update(certificate.raw).digest("hex")!==intent.fingerprintSha256) throw failure("material_reconciliation_mismatch");
      const connector=windowsConnector||require("../windows-material/store-only-connector").createStoreOnlyConnector({binding,stateDir});
      return connector.withLock(async signal=>{
        const installed={certificatePem,fingerprintSha256:intent.fingerprintSha256};
        try { if(!await connector.verify(installed,signal))throw failure("material_reconciliation_mismatch"); }
        catch(error) {
          // The import may have failed before it wrote anything. Only an
          // unresolved import qualifies, never a certificate that disappeared.
          if (intent.verificationOnly === true || (previous.uncertain !== true && previous.installed !== false) ||
              !await connector.absent(installed, signal).catch(() => false)) throw error;
          signal?.throwIfAborted();
          const released=await complete({reconciled:true,installed:false,bindingId:intent.bindingId,generation:intent.generation},
            {...previous,uncertain:false,installed:false,reconciledAt:new Date().toISOString()});
          // A signed inspection identifies the exact certificate checked.
          return originalJobId ? { ...released, fingerprintSha256: intent.fingerprintSha256 } : released;
        }
        return complete({reconciled:true,bindingId:intent.bindingId,generation:intent.generation,fingerprintSha256:intent.fingerprintSha256},
          {...previous,uncertain:false,installed:undefined,reconciledAt:new Date().toISOString()});
      });
    }
    if(binding.target.type==="windows-iis") {
      const certificatePem=previous.certificatePem;
      let certificate;
      try {certificate=new crypto.X509Certificate(certificatePem);}catch{throw failure("material_reconciliation_mismatch");}
      if(crypto.createHash("sha256").update(certificate.raw).digest("hex")!==intent.fingerprintSha256 ||
        binding.probes.some(probe=>!certificate.checkHost(probe.sni,{subject:"never"})))throw failure("material_reconciliation_mismatch");
      const connector=windowsConnector||require("../windows-material").createWindowsConnector({binding,stateDir});
      return connector.withLock(async signal=>{
        if(!await connector.verify({certificatePem,fingerprintSha256:intent.fingerprintSha256},signal))throw failure("material_reconciliation_mismatch");
        for(const probe of binding.probes){const proof=await probeListener(probe,intent.fingerprintSha256,binding.verificationPolicy);if(!proof.servedVerified||binding.verificationPolicy==="trust"&&!proof.trustValidated)throw failure("material_reconciliation_mismatch");}
        return complete({reconciled:true,bindingId:intent.bindingId,generation:intent.generation,fingerprintSha256:intent.fingerprintSha256},
          {...previous,uncertain:false,reconciledAt:new Date().toISOString()});
      });
    }
    // New journals retain public chain proof, never key bytes. For older
    // journals recover that proof by an exact, read-only customer-store fetch.
    let expected = { certificatePem: previous.certificatePem };
    if (typeof expected.certificatePem !== "string") {
      if (!stores) throw failure("material_reconciliation_mismatch");
      const store = createMaterialStore(stores,intent,{fixtureLoopbackHttp});
      expected = await store.fetch(intent.providerVersion);
      validateBundle(expected,intent,store.scope);
    }
    try {
      if(!installedPairMatches(binding,policyEngine,intent.fingerprintSha256,expected))throw failure("material_reconciliation_mismatch");
    } catch { throw failure("material_reconciliation_mismatch"); }
    if(binding.verificationPolicy!=="installed")for(const p of binding.probes){const proof=await probeListener(p,intent.fingerprintSha256,binding.verificationPolicy);if(!proof.servedVerified || binding.verificationPolicy==="trust"&&!proof.trustValidated)throw failure("material_reconciliation_mismatch");}
    return complete({reconciled:true,bindingId:intent.bindingId,generation:intent.generation,fingerprintSha256:intent.fingerprintSha256},
      {...previous,certificatePem:expected.certificatePem,uncertain:false,reconciledAt:new Date().toISOString()});
  });
}

// Read-only customer-side checks: no writes, lock claims, marker updates,
// install, command execution or service reload.
async function preflightPinnedDeployment({job,stores,bindings,stateDir,policyEngine,checkLease=async()=>{},fixtureLoopbackHttp=false,platform=process.platform}){
  const diagnostics=[];
  const check=(code,status)=>diagnostics.push({code,status});
  let intent,binding,store;
  try{
    ({intent,binding}=resolveBindingPolicy(job,bindings,policyEngine,{platform}));
    store=createMaterialStore(stores,intent,{fixtureLoopbackHttp});
    check("material_local_policy_current","passed");
  }catch(error){return {readOnly:true,ready:false,diagnostics:[{code:/^material_[a-z_]+$/.test(error.code || "")?error.code:"material_preflight_policy_invalid",status:"blocked"}]};}
  const lock=path.join(stateDir,"material-locks",`${crypto.createHash("sha256").update(`binding:${intent.workspaceId}:${intent.bindingId}`).digest("hex")}.lock`);
  check("material_live_lock_present",fs.existsSync(lock)?"blocked":"passed");
  const record=path.join(stateDir,"material-bindings",`${intent.bindingId}.json`);
  if(fs.existsSync(record)){
    try{const previous=JSON.parse(readProtectedFile(record,MAX_BINDING_JOURNAL_BYTES));
      check("material_binding_uncertain",previous.uncertain?"blocked":"passed");
      check("material_stale_generation",previous.generation>intent.generation?"blocked":"passed");
    }catch{check("material_binding_state_invalid","blocked");}
  }
  for(const file of [binding.target.certPath,binding.target.keyPath,binding.target.chainPath].filter(Boolean)){
    try{const parent=fs.realpathSync(path.dirname(file));
      if(!policyEngine.checkPath(path.join(parent,path.basename(file))).allowed || fs.existsSync(file)&&fs.lstatSync(file).isSymbolicLink())throw failure("material_destination_denied");
      fs.accessSync(parent,fs.constants.W_OK);check("material_destination_permissions","passed");
    }catch{check("material_destination_permissions","blocked");}
  }
  if (binding.target.type === "endpoint" && binding.verificationPolicy !== "installed" &&
    intent.verificationOnly !== true && intent.preparationOnly !== true) {
    const refs=binding.reloadCommandRefs;
    const allowed=refs && ["validate","reload"].every(key=>typeof refs[key]==="string" && policyEngine.checkCommandRef?.(refs[key])?.allowed===true);
    check("material_reload_allowlist",allowed?"passed":"blocked");
  }
  if (binding.verificationPolicy !== "installed") {
    const probes=binding.probes.every(probe=>typeof probe.dialAddress==="string" && Number.isInteger(probe.port) && probe.port>0 && probe.port<=65535 && typeof probe.sni==="string" && /^[a-z0-9.-]{1,253}$/i.test(probe.sni));
    check("material_probe_configuration",probes?"passed":"blocked");
    // Read-only TLS presence checks use only the customer's pinned local
    // probes. A reachable listener is not proof that the new version is served
    // or trusted, and no command is executed to infer service existence.
    let present=probes;
    if(probes)for(const probe of binding.probes){try{const observed=await probeListener(probe,intent.fingerprintSha256,"served");if(!observed.observedFingerprintSha256)present=false;}catch{present=false;}}
    check(present?"material_service_listener_present":"material_service_target_unverified",present?"passed":"unknown");
  }
  if(intent.verificationOnly!==true && intent.preparationOnly!==true)check("material_activation_window",activationDecision(intent.activationPolicy).allowed?"passed":"blocked");
  try{await checkLease();const bundle=await store.fetch(intent.providerVersion);validateBundle(bundle,intent,store.scope);await checkLease();check("material_exact_version_authorized","passed");}
  catch(error){check(/^material_[a-z_]+$/.test(error.code || "")?error.code:"material_exact_version_unavailable","blocked");}
  return {readOnly:true,bindingId:intent.bindingId,materialVersionId:intent.materialVersionId,
    ready:diagnostics.every(item=>item.status==="passed"),diagnostics};
}

module.exports = { withMaterialLock, withPublicationSession, publicationSession, resolveBindingPolicy, executePinnedDeployment, reconcilePinnedDeployment, preflightPinnedDeployment, probeListener, deployWroteNothing };
