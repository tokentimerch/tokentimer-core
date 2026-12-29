// Installed-agent rehearsal. Only the control plane is a local fixture.
// Vault, publication, the Windows service, import and independent readback are real.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { randomBytes, randomUUID as id, X509Certificate, createHash } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import { createRequire } from "node:module";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { buildVaultPolicies } from "../../apps/dashboard/src/components/onboarding/certopsConfig.js";
import {
  publishedCertificateInput,
  materialConfigs,
  materialSetup,
  windowsStoreConfig,
} from "../../apps/dashboard/src/components/onboarding/materialSetupModel.js";
const require = createRequire(import.meta.url);
const { createVaultStore, validateBundle } = require("../../packages/agent/src/material-store");
const { computeCertificateFingerprint, parseDnsSans } = require("../../packages/agent/src/verify");
const {
  generateSigningKeyPair,
  signJobPayload,
  verifyJobEnvelope,
} = require("../../packages/agent/src/signing");
const { createPolicyEngine, loadPolicyConfig } = require("../../packages/agent/src/policy");
const { applyRestrictivePermissions } = require("../../packages/agent/src/platform");
const { validateStoreOnlyBinding } = require("../../packages/agent/src/windows-material/store-only-policy");
const hex = (n) => randomBytes(n).toString("hex");
const workspaceId = id(),
  groupId = id(),
  bindingId = id(),
  materialVersionId = id();
const ids = { workspaceId, groupId, materialVersionId };
const binding = {
  id: bindingId,
  deployment_profile_ref: "shared-store",
  profile_revision: 1,
  authorization_revision: 1,
};
const setup = { ...materialSetup({ chosenAgentId: id() }), groupId };
const address = "https://127.0.0.1:8200";
const names = ["shared.lab.test", "alias.lab.test"];
const prefix = "/api/v1/certops/agent/";
const issuer = "lab-issuer";
const auth = "ttboot_" + hex(32);
const credential = "ttagent_" + hex(8) + "_" + hex(32);
const keys = generateSigningKeyPair();
const common = {
  groupId,
  materialVersionId,
  rolloutId: id(),
  materialStoreRef: "customer",
  bindingId,
  deploymentProfileRef: binding.deployment_profile_ref,
  profileRevision: 1,
  authorizationRevision: 1,
  verificationPolicy: "installed",
  connector: "windows-material-store-only-v1",
  generation: 1,
};
const state = { agent: null, beats: 0, claims: 0, leases: 0, terminal: null, pending: null };
function issuerStores(publication, caFile, tokenFile) {
  // The guide validates paths for a Linux issuer. Map only its local files
  // to the temporary Windows fixture after building the issuer's policy.
  const configs = materialConfigs({
    setup,
    address,
    workspaceId,
    groupId,
    issuerAgentId: issuer,
    caFile: "/etc/tokentimer/vault-ca.pem",
    ...publishedCertificateInput({ zone: "lab.test" }, { publication }),
  });
  assert(configs.ok);
  const stores = configs.issuer.materialStores;
  stores.customer.caFile = caFile;
  stores.customer.tokenFile = tokenFile;
  return stores;
}
function guide(wireAgentId, publication, caFile) {
  const given = publishedCertificateInput({ names: ["earlier.lab.test"], zone: "lab.test" }, { publication });
  const win = windowsStoreConfig({ setup, workspaceId, ...given, address, caFile, wireAgentId, binding });
  assert(win.ok);
  const config = win.config;
  assert(config.execution.enabled && !config.execution.dryRun);
  assert.deepEqual(config.materialStores.customer.groups[groupId].sans, names);
  assert.equal(config.materialStores.customer.groups[groupId].keyAlgorithm, "rsa");
  return config;
}
function order(agentId, published) {
  const now = Date.now();
  const claimId = id();
  const job = {
    schemaVersion: 1,
    jobId: id(),
    attemptId: claimId,
    claimId,
    workspaceId,
    agentId,
    certificateId: id(),
    action: "deploy-from-store",
    mode: "real",
    target: { type: "endpoint", reference: bindingId },
    keyMode: "vault-managed",
    issuedAt: new Date(now - 1000).toISOString(),
    requestedAt: new Date(now - 1000).toISOString(),
    expiresAt: new Date(now + 300000).toISOString(),
    nonce: hex(24),
    signingKeyId: keys.signingKeyId,
    materialDeployment: {
      ...common,
      providerVersion: published.providerVersion,
      fingerprintSha256: published.fingerprintSha256,
    },
  };
  return { ...job, signature: signJobPayload({ job, privateKeyPem: keys.privateKeyPem }) };
}
function route(routeName, bearer, msg) {
  const body = msg.body;
  if (routeName === "register" && bearer === auth && !state.agent && msg.messageType === "register") {
    assert.equal(body.platform, "win32");
    for (const cap of ["deploy-from-store-v1", "material-store-vault-kv2-v1", common.connector])
      assert(body.declaredCapabilities.includes(cap));
    state.agent = msg.agentId;
    return [
      201,
      {
        agentId: state.agent,
        protocolVersion: msg.protocolVersion,
        credential,
        signingKeyId: keys.signingKeyId,
        signingPublicKeyPem: keys.publicKeyPem,
      },
    ];
  }
  if (bearer !== credential || !state.agent) return [403, {}];
  const job = state.pending;
  if (job && routeName === "jobs/" + job.jobId + "/lease") {
    if (!state.claims || msg.claimId !== job.claimId || Date.parse(job.expiresAt) <= Date.now())
      return [409, {}];
    state.leases++;
    return [200, { ok: true, leaseExpiresAt: job.expiresAt }];
  }
  if (msg.agentId !== state.agent) return [403, {}];
  if (routeName === "heartbeat") {
    state.beats++;
    return [200, { ok: true }];
  }
  if (routeName === "jobs/claim") {
    if (!job || state.claims) return [200, { jobs: [] }];
    assert(body.supportedActions.includes(job.action));
    state.claims++;
    return [200, { jobs: [job] }];
  }
  if (routeName === "jobs/results") {
    if (msg.messageType === "result") {
      assert(
        job &&
          state.claims === 1 &&
          body.jobId === job.jobId &&
          body.claimId === job.claimId &&
          body.nonce === job.nonce,
      );
      state.terminal = body;
    }
    return [200, { ok: true, evidenceCount: body.evidenceItems?.length || 0 }];
  }
  return [404, {}];
}
async function handle(req, res) {
  try {
    assert(req.method === "POST" && req.url.startsWith(prefix));
    let data = "";
    for await (const chunk of req) {
      data += chunk;
      assert(data.length < 1024 * 1024);
    }
    const [code, response] = route(
      req.url.slice(prefix.length),
      req.headers.authorization?.replace(/^Bearer /, ""),
      JSON.parse(data),
    );
    res.writeHead(code, { "Content-Type": "application/json" }).end(JSON.stringify(response));
  } catch {
    state.invalid = true;
    res.writeHead(400).end();
  }
}
async function check() {
  const caFile = "C:\\Program Files\\Test\\vault-ca.pem";
  const tokenFile = "C:\\Program Files\\Test\\issuer-token";
  const stores = issuerStores({ names, keyAlgorithm: "rsa" }, caFile, tokenFile);
  assert.equal(stores.customer.caFile, caFile);
  assert.equal(stores.customer.tokenFile, tokenFile);
  assert.equal(stores.customer.groups[groupId].keyAlgorithm, "rsa");
  assert.deepEqual(stores.customer.groups[groupId].sans, names);
  createVaultStore(stores, { ...ids, materialStoreRef: "customer" });
  const config = guide("win-test", { names, keyAlgorithm: "rsa" }, "C:\\Test\\ca.pem");
  assert.throws(() => guide("win-test", { names, keyAlgorithm: "ec" }, "C:\\Test\\ca.pem"));
  const job = order("win-test", { providerVersion: 1, fingerprintSha256: hex(32) });
  const verify = (claimed) =>
    verifyJobEnvelope({ claimed, publicKeyPem: keys.publicKeyPem, pinnedSigningKeyId: keys.signingKeyId })
      .allowed;
  assert(verify(job));
  assert(!verify({ ...job, agentId: "other" }));
  const policy = createPolicyEngine(loadPolicyConfig(config.policy), {
    declaredTargetSelectors: config.declaredTargetSelectors,
  });
  assert(policy.checkTargetScope(bindingId).allowed);
  assert(!policy.checkTargetScope(id()).allowed);
  assert.equal(route("register", "wrong", {})[0], 403);
  const { createProtocolClient } = require("../../packages/agent/src/protocol");
  const client = createProtocolClient({
    serverUrl: "https://controller.lab.test",
    agentId: "win-test",
    protocolVersion: "1.0.0",
    getCredential: () => credential,
    fetchImpl: async (url, request) => {
      const [status, body] = route(
        new URL(url).pathname.slice(prefix.length),
        request.headers.authorization.slice(7),
        JSON.parse(request.body),
      );
      return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    },
  });
  const registration = await client.register({
    bootstrapToken: auth,
    bootstrapTokenId: "unknown",
    agentVersion: "0.23.0",
    nodeVersion: process.version,
    hostname: "test",
    platform: "win32",
    declaredCapabilities: ["deploy-from-store-v1", "material-store-vault-kv2-v1", common.connector],
  });
  assert.equal(registration.signingKeyId, keys.signingKeyId);
  await client.heartbeat({ agentVersion: "0.23.0", supportedOperations: [job.action] });
  state.pending = job;
  const [claimed] = await client.claim({ supportedActions: [job.action] });
  assert(verify(claimed));
  assert.equal((await client.claim({ supportedActions: [job.action] })).length, 0);
  assert.equal((await client.renewLease({ jobId: job.jobId, claimId: id() })).ok, false);
  assert.equal((await client.renewLease({ jobId: job.jobId, claimId: job.claimId })).ok, true);
  await client.reportResult({
    jobId: job.jobId,
    claimId: job.claimId,
    nonce: job.nonce,
    attemptId: job.attemptId,
    status: "blocked",
  });
  assert.equal(state.terminal.status, "blocked");
  console.log("Guide, local policy, signed claim and protocol checks passed. No native operation.");
}
async function until(test, wait = 90000) {
  const end = Date.now() + wait;
  while (Date.now() < end) {
    if (state.invalid) throw Error("protocol");
    if (await test()) return;
    await delay(500);
  }
  throw Error("timeout");
}
const rootToken = hex(32);
async function vaultCall(name, body, ca, expected = 200, token = rootToken) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      address + "/v1/" + name,
      {
        ca,
        method: body ? "POST" : "GET",
        signal: AbortSignal.timeout(8000),
        headers: { "X-Vault-Token": token, "Content-Type": "application/json" },
      },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          try {
            assert.equal(res.statusCode, expected);
            resolve(data ? JSON.parse(data) : {});
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on("error", reject);
    req.end(body ? JSON.stringify(body) : undefined);
  });
}
const read = (file) => fs.readFileSync(file, "utf8");
function certificates(lab) {
  const openssl = (...args) =>
    execFileSync("openssl.exe", args, { cwd: lab, stdio: "pipe", timeout: 30000, windowsHide: true });
  openssl(
    "req",
    "-new",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-nodes",
    "-subj",
    "/CN=Disposable Test CA",
    "-days",
    "2",
    "-keyout",
    "ca.key",
    "-out",
    "ca.pem",
    "-addext",
    "basicConstraints=critical,CA:true",
    "-addext",
    "keyUsage=critical,keyCertSign,cRLSign",
  );
  for (const [name, cn, san] of [
    ["api", "localhost", "IP:127.0.0.1"],
    ["shared", names[0], names.map((n) => "DNS:" + n).join(",")],
  ]) {
    fs.writeFileSync(
      path.join(lab, name + ".ext"),
      "basicConstraints=critical,CA:false\nextendedKeyUsage=serverAuth\nsubjectAltName=" + san + "\n",
    );
    openssl(
      "req",
      "-new",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-subj",
      "/CN=" + cn,
      "-keyout",
      name + ".key",
      "-out",
      name + ".csr",
    );
    openssl(
      "x509",
      "-req",
      "-in",
      name + ".csr",
      "-CA",
      "ca.pem",
      "-CAkey",
      "ca.key",
      "-CAcreateserial",
      "-days",
      "1",
      "-out",
      name + ".pem",
      "-extfile",
      name + ".ext",
    );
  }
  for (const host of names) openssl("verify", "-CAfile", "ca.pem", "-verify_hostname", host, "shared.pem");
}
async function installed() {
  const env = process.env;
  assert(
    process.platform === "win32" &&
      process.arch === "x64" &&
      env.GITHUB_ACTIONS === "true" &&
      env.RUNNER_ENVIRONMENT === "github-hosted" &&
      env.GITHUB_REPOSITORY === "tokentimerch/tokentimer-core" &&
      env.GITHUB_EVENT_NAME === "push" &&
      env.GITHUB_REF === "refs/heads/test/rsa-service-windows-024",
  );
  const code = hex(12),
    lab = path.join(env.ProgramFiles, "TokenTimerRsa-" + code);
  const script = path.resolve("scripts/rsa-service/native.ps1");
  const ps = async (step, extra = {}) => {
    console.log("Native stage:", step);
    try {
      await promisify(execFile)("pwsh.exe", ["-NoProfile", "-NonInteractive", "-File", script, step], {
        env: { ...env, TT_CASE: code, ...extra },
        windowsHide: true,
        timeout: step === "Stage" ? 220000 : 150000,
      });
    } catch (e) {
      // Never print installer output containing credentials or host identifiers.
      const known = [
        "Vault digest mismatch",
        "Expected a SHA-256 fingerprint",
        "Fresh destination required",
        "install must run from an elevated",
        "The term",
        "unexpected package fingerprint",
        "packaged Node runtime validation failed",
        "installation preflight refused",
        "failed to stage the agent package",
        "unknown argument",
        "API URL",
        "workspace-id is required",
        "bootstrap token is required",
        "bootstrap token does not look like",
        "failed to load",
        "Access to the path",
        "Access is denied",
        "access rule",
        "Installer failed",
        "cannot acquire trusted installation lock",
        "launcher authorization failed",
        "bundled agent installation or state is present",
        "generic installer cannot proceed",
        "not digitally signed",
        "running scripts is disabled",
        "failed to register",
        "failed to create",
        "cannot combine",
        "access denied",
        "security descriptor",
        "failed to configure",
        "CA bundle",
        "bootstrap token",
        "ca-bundle",
        "Failed to establish token owner",
        "Agent already present",
        "Unexpected key ACL",
        "Certificate/key mismatch",
        "Leaf already present",
        "protected",
        "must not",
        "untrusted",
        "installer requires",
        "failed to start",
        "interrupted upgrade recovery failed",
        "Unexpected service or runtime",
        "Node runtime path",
        "Runner contains an agent",
        "Unexpected Windows key custody",
        "Unexpected key access",
        "Missing or duplicate imported leaf",
        "Unable to secure local agent",
        "Failed to secure test token",
      ];
      const error = (e.stderr || "").replace(/\x1b\[[0-9;]*m/g, "");
      const location = error.match(/LAB_FAULT [a-z]+ (?:lab|installer) \d+ [A-Za-z]{2,80}/)?.[0] || "";
      const progress = ["Legacy generic package", "Node runtime", "Installing agent package",
        "write config", "operator ACL", "bootstrap", "register service", "start service"];
      console.error("Native step failed", step, e.code, location, {
        known: known.filter(tag => error.includes(tag)),
        reached: progress.filter(tag => e.stdout?.includes(tag)),
        installerFailure: error.includes("install-agent: ERROR:"),
      });
      throw Error("native");
    }
  };
  await ps("Stage");
  phase = "create test CA";
  certificates(lab);
  const server = https.createServer(
    { cert: read(path.join(lab, "api.pem")), key: read(path.join(lab, "api.key")) },
    handle,
  );
  const p = (name) => path.join(lab, name);
  const tlsDir = p("tls");
  fs.mkdirSync(tlsDir);
  const caFile = path.join(tlsDir, "vault-ca.pem");
  const vault = spawn(
    p("vault/vault.exe"),
    ["server", "-dev", "-dev-tls", "-dev-tls-cert-dir=" + tlsDir, "-dev-listen-address=127.0.0.1:8200"],
    {
      cwd: lab,
      env: { ...env, HOME: lab, USERPROFILE: lab, VAULT_DEV_ROOT_TOKEN_ID: rootToken },
      windowsHide: true,
      stdio: "ignore",
    },
  );
  let failed = false,
    started = false,
    proof;
  vault.on("error", () => {
    failed = true;
  });
  try {
    phase = "Vault HTTPS";
    await until(async () => {
      assert(!failed && vault.exitCode === null);
      if (!fs.existsSync(caFile)) return false;
      try {
        return (await vaultCall("sys/health", null, read(caFile))).version === "1.21.4";
      } catch {
        return false;
      }
    }, 30000);
    const ca = read(caFile);
    phase = "Vault scope";
    const tokens = {};
    const policies = buildVaultPolicies(ids);
    for (const role of ["issuer", "consumer"]) {
      await vaultCall("sys/policies/acl/" + role, { policy: policies[role] }, ca, 204);
      tokens[role] = (
        await vaultCall("auth/token/create", { policies: [role], no_default_policy: true, ttl: "15m" }, ca)
      ).auth.client_token;
    }
    const cert = read(p("shared.pem")),
      x509 = new X509Certificate(cert);
    const publication = {
      names: parseDnsSans(x509.subjectAltName),
      keyAlgorithm: x509.publicKey.asymmetricKeyType,
    };
    const leaf = computeCertificateFingerprint(cert);
    const bundle = {
      schemaVersion: 1,
      ...ids,
      certificatePem: cert,
      privateKeyPem: read(p("shared.key")),
      fingerprintSha256: leaf,
      sans: publication.names,
    };
    const intent = { ...ids, materialStoreRef: "customer" };
    phase = "publish via Vault KV v2";
    const stores = issuerStores(publication, caFile, p("issuer-token"));
    const store = stores.customer;
    phase = "issuer credentials";
    fs.writeFileSync(store.tokenFile, tokens.issuer, { flag: "wx" });
    applyRestrictivePermissions(store.tokenFile);
    phase = "Vault publication";
    const client = createVaultStore(stores, intent);
    const published = await client.publish(bundle);
    assert.equal(published.providerVersion, 1);
    assert.equal(published.fingerprintSha256, leaf);
    assert.deepEqual(await client.publish(bundle), published);
    phase = "consumer write denial";
    await vaultCall(
      "secret/data/" + store.groups[groupId].prefix + "/bundles/" + id(),
      { data: { probe: "forbidden" } },
      ca,
      403,
      tokens.consumer,
    );
    await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
    const api = "https://127.0.0.1:" + server.address().port;
    phase = "installer and registration";
    started = true;
    await ps("Install", {
      TOKENTIMER_AGENT_BOOTSTRAP_TOKEN: auth,
      TT_API: api,
      TT_WORKSPACE: workspaceId,
      TT_CONSUMER_TOKEN: tokens.consumer,
      TT_LEAF: leaf,
    });
    await until(() => state.agent && state.beats > 0);
    await ps("Pause");
    const configPath = "C:\\ProgramData\\TokenTimerAgent\\state\\config.json";
    const existing = JSON.parse(read(configPath));
    assert(
      existing.agentId === state.agent && existing.workspaceId === workspaceId && existing.serverUrl === api,
    );
    phase = "actual guide settings";
    const config = guide(state.agent, publication, caFile);
    const scope = config.materialStores.customer.groups[groupId];
    assert.equal(
      config.materialStores.customer.tokenFile,
      path.join(path.dirname(configPath), "material-store-token"),
    );
    validateBundle(bundle, intent, scope);
    assert.throws(() => validateBundle(bundle, intent, { ...scope, keyAlgorithm: "ec" }), {
      code: "material_bundle_invalid",
    });
    const policy = createPolicyEngine(loadPolicyConfig(config.policy), {
      declaredTargetSelectors: config.declaredTargetSelectors,
    });
    validateStoreOnlyBinding(common, config.materialBindings[bindingId], policy);
    fs.writeFileSync(
      configPath,
      JSON.stringify({ ...existing, ...config, pollIntervalMs: 3000, heartbeatIntervalMs: 5000 }),
    );
    const prior = state.beats;
    phase = "service restart";
    await ps("Start", { TT_LEAF: leaf });
    await until(() => state.beats > prior);
    phase = "signed deployment";
    state.pending = order(state.agent, published);
    await until(() => state.terminal, 140000);
    const result = state.terminal,
      r = result.deploymentReceipt;
    if (result.status !== "succeeded") {
      const reason = result.errorMessage || result.rejectionReason;
      console.error("Result", result.status, /^[a-z_]{3,80}$/.test(reason) ? reason : "unspecified");
      throw Error("deployment");
    }
    assert(state.leases >= 3 && state.claims === 1);
    assert(r.fetched && r.installed && !r.bound && !r.servedVerified && !r.trustValidated);
    assert(
      r.fingerprintSha256 === leaf &&
        r.bindingId === bindingId &&
        r.materialVersionId === materialVersionId &&
        r.workspaceId === workspaceId &&
        r.groupId === groupId &&
        r.generation === 1,
    );
    phase = "independent Windows store readback";
    await ps("Verify", { TT_LEAF: leaf });
    proof = {
      harness: env.GITHUB_SHA,
      product: "b0ed10dc80504a12f89c184cc66c75921659e8a4",
      runner: env.ImageOS,
      node: process.version,
      source: "generic unsigned build",
      serviceHostSha256: createHash("sha256")
        .update(fs.readFileSync(p("package/bin/tokentimer-agent-host-amd64.exe")))
        .digest("hex"),
      vault: "1.21.4 KV v2 HTTPS",
      controlPlane: "loopback test server",
      service: "TokenTimerAgent LocalSystem",
      installer: "Windows PowerShell",
      version: published.providerVersion,
      publication,
      sha256: leaf,
      consumerWrite: 403,
      claims: state.claims,
      leases: state.leases,
      store: "LocalMachine\\My",
      key: "non-exportable machine RSA 2048",
      acl: "SYSTEM and Administrators",
      signatureReadback: true,
    };
  } finally {
    try {
      if (started) await ps("Stop");
    } finally {
      server.closeAllConnections();
      server.close();
      if (vault.exitCode === null && vault.pid) {
        vault.kill();
        await until(() => vault.exitCode !== null || vault.signalCode !== null, 10000);
      }
    }
  }
  console.log("Verified", JSON.stringify(proof));
}
let phase = "host guard";
if (process.argv[2] === "--check") await check();
else if (process.argv[2] === "--installed") {
  try {
    await installed();
  } catch (error) {
    console.error("Qualification failed:", phase, error.code || error.name, {
      sourceLine: error.stack?.match(/lab\.mjs:(\d+):/)?.[1],
      registered: !!state.agent,
      heartbeats: state.beats,
      claims: state.claims,
      leases: state.leases,
      invalid: !!state.invalid,
    });
    process.exitCode = 1;
  }
} else throw Error("Expected --check or --installed");
