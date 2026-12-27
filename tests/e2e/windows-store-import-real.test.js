"use strict";
// Native failure and recovery of a shared certificate import into LocalMachine\My,
// without IIS. The agent's own deployment, Windows helper and recovery command run
// unchanged; only the input of the import that must fail is altered.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");
const material = require("../../packages/agent/src/material-store");
const { executePinnedDeployment, reconcilePinnedDeployment } = require("../../packages/agent/src/material-store/lifecycle");
const { createStoreOnlyConnector } = require("../../packages/agent/src/windows-material/store-only-connector");
const { computeCertificateFingerprint } = require("../../packages/agent/src/verify");

const windowsPowerShell = path.join(process.env.SystemRoot || "", "System32/WindowsPowerShell/v1.0");
const powershell = (script) => execFileSync(path.join(windowsPowerShell, "powershell.exe"), ["-NoProfile", "-NonInteractive", "-Command", script],
  { encoding: "utf8", windowsHide: true, timeout: 120000, env: { ...process.env, PSModulePath: path.join(windowsPowerShell, "Modules") } }).trim();
const keyDirectory = path.join(process.env.ProgramData || "", "Microsoft/Crypto/Keys");
const recoveryCommand = path.join(__dirname, "../../packages/agent/bin/reconcile-material-binding.js");
const connectorId = "windows-material-store-only-v1";
const san = "failed-import.example.test";

function certificate(directory, algorithm) {
  const { privateKey } = algorithm === "rsa"
    ? crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
    : crypto.generateKeyPairSync("ec", { namedCurve: algorithm });
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const keyFile = path.join(directory, "key.pem"), certFile = path.join(directory, "cert.pem");
  material.writeProtectedFile(keyFile, privateKeyPem);
  execFileSync(path.join(process.env.ProgramFiles, "Git/usr/bin/openssl.exe"), ["req", "-new", "-x509", "-key", keyFile, "-out", certFile,
    "-days", "2", "-sha256", "-subj", `/CN=${san}`, "-addext", `subjectAltName=DNS:${san}`, "-addext", "extendedKeyUsage=serverAuth", "-addext", "basicConstraints=critical,CA:false"],
  { windowsHide: true, stdio: "pipe", timeout: 30000 });
  const certificatePem = fs.readFileSync(certFile, "utf8");
  return { certificatePem, privateKeyPem, fingerprintSha256: computeCertificateFingerprint(certificatePem),
    thumbprint: new crypto.X509Certificate(certificatePem).fingerprint.replace(/:/g, "") };
}

function storeHas(thumbprint) {
  const script = `(New-Object Security.Cryptography.X509Certificates.X509Store('My','LocalMachine'))|ForEach-Object{$_.Open('ReadOnly');@($_.Certificates|Where-Object{$_.Thumbprint -eq '${thumbprint}'}).Count}`;
  return powershell(script) === "1";
}

for (const algorithm of ["rsa", "prime256v1", "secp384r1"]) test(
  `real Windows store: a failed ${algorithm} import without effect does not block the next one, and a leftover key does`,
  // skip-reason: platform — requires an elevated, disposable Windows Server.
  { skip: process.env.TT_WINDOWS_MATERIAL_REAL !== "1", timeout: 600000 },
  async (t) => {
    assert.equal(process.platform, "win32");
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "tt-store-import-"));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const configDir = path.join(directory, "state"), bindingId = crypto.randomUUID();
    const ids = { workspaceId: crypto.randomUUID(), groupId: crypto.randomUUID(), materialVersionId: crypto.randomUUID() };
    const { thumbprint, ...issued } = certificate(directory, algorithm);
    const server = http.createServer((_request, response) => response.end(JSON.stringify({ data: {
      data: { schemaVersion: 1, ...ids, ...issued, sans: [san] }, metadata: { version: 1, deletion_time: "", destroyed: false } } })));
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.after(() => { server.closeAllConnections(); server.close(); });
    const tokenFile = path.join(directory, "token");
    material.writeProtectedFile(tokenFile, "synthetic-token");
    const scope = { deploymentProfileRef: "store", profileRevision: 1, authorizationRevision: 1, verificationPolicy: "installed",
      connector: connectorId, materialStoreRef: "fixture" };
    const binding = { workspaceId: ids.workspaceId, groupId: ids.groupId, agentId: "store-agent", ...scope, serviceAccountSids: ["S-1-5-20"],
      target: { type: "windows-cert-store", reference: bindingId, store: "My" }, probes: [] };
    const options = (generation, altered) => ({
      job: { jobId: crypto.randomUUID(), workspaceId: ids.workspaceId, agentId: "store-agent", materialDeployment: { ...ids, ...scope, bindingId,
        provider: "vault-kv2", providerVersion: 1, generation, fingerprintSha256: issued.fingerprintSha256 } },
      stores: { fixture: { provider: "vault-kv2", address: `http://127.0.0.1:${server.address().port}`, mount: "secret", tokenFile, timeoutMs: 30000,
        groups: { [ids.groupId]: { workspaceId: ids.workspaceId, prefix: `${ids.workspaceId}/${ids.groupId}`, sans: [san], keyAlgorithm: algorithm === "rsa" ? "rsa" : "ec" } } } },
      bindings: { [bindingId]: binding }, stateDir: configDir, policyEngine: { checkTargetScope: () => ({ allowed: true }) }, checkLease: async () => {},
      fixtureLoopbackHttp: true,
      ...(altered ? { windowsConnector: createStoreOnlyConnector({ binding, stateDir: configDir, io: { ...material,
        writeProtectedJson: (file, input) => material.writeProtectedJson(file, input.operation === "import" ? { ...input, ...altered } : input) } }) } : {}),
    });
    const record = path.join(configDir, "material-bindings", `${bindingId}.json`);
    const recorded = () => JSON.parse(material.readProtectedFile(record));
    material.protectDirectory(configDir);
    material.writeProtectedJson(path.join(configDir, "config.json"), { serverUrl: "https://tokentimer.example.test", workspaceId: ids.workspaceId, execution: { enabled: true, dryRun: false },
      agentId: "store-agent", declaredTargetSelectors: [bindingId], materialBindings: { [bindingId]: binding } });
    const recover = () => {
      const result = spawnSync(process.execPath, [recoveryCommand, bindingId], { encoding: "utf8", windowsHide: true, timeout: 180000,
        env: { ...process.env, TOKENTIMER_AGENT_CONFIG_DIR: configDir } });
      return result.status === 0 ? JSON.parse(result.stdout) : result.stderr.trim();
    };
    const keys = fs.readdirSync(keyDirectory);
    const addedKeys = () => fs.readdirSync(keyDirectory).filter((name) => !keys.includes(name));
    t.after(() => {
      powershell(`if(Test-Path 'Cert:\\LocalMachine\\My\\${thumbprint}'){Remove-Item 'Cert:\\LocalMachine\\My\\${thumbprint}' -DeleteKey}`);
      assert.deepEqual(addedKeys(), []);
    });

    // Windows refuses the file password before it writes anything.
    const refused = await executePinnedDeployment(options(1, { password: "wrong" }));
    assert.deepEqual([refused.status, refused.errorMessage], ["failed", "material_windows_import_failed"]);
    assert.deepEqual([recorded().uncertain, recorded().installed, storeHas(thumbprint), addedKeys()], [false, false, false, []]);

    // Windows saves the private key, then the helper stops before it adds the certificate.
    const partial = options(2, { thumbprint: "0".repeat(40) });
    assert.equal((await executePinnedDeployment(partial)).status, "orphaned_unknown_effect");
    assert.deepEqual([recorded().uncertain, storeHas(thumbprint), addedKeys().length], [true, false, 1]);
    const next = options(2);
    next.job = partial.job;
    await assert.rejects(() => executePinnedDeployment(next), { code: "material_binding_uncertain" });
    assert.equal(recover(), "material_windows_verify_failed");
    assert.equal(recorded().uncertain, true);

    // Once the leftover key is gone, the recovery command releases the destination.
    fs.rmSync(path.join(keyDirectory, addedKeys()[0]));
    const absent = await reconcilePinnedDeployment({ ...next, originalJobId: partial.job.jobId });
    assert.deepEqual(absent, { reconciled: true, installed: false, bindingId, generation: 2, fingerprintSha256: issued.fingerprintSha256 });
    assert.deepEqual(recover(), { reconciled: true, installed: false, bindingId, generation: 2 });
    const installed = await executePinnedDeployment(next);
    assert.deepEqual([installed.status, installed.errorMessage, installed.deploymentReceipt.installed], ["succeeded", null, true]);
    assert.deepEqual([storeHas(thumbprint), addedKeys().length], [true, 1]);
    assert.deepEqual(recover(), { reconciled: true, bindingId, generation: 2, fingerprintSha256: issued.fingerprintSha256 });
  },
);
