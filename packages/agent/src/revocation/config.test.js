"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { X509Certificate } = require("node:crypto");
const { validateObservedRevocation, readCertificateBundle, freshSystemRoots, freshWindowsIntermediates, loadTrustMaterial } = require("./config");

const cert = fs.readFileSync(path.join(__dirname, "../verify/fixtures/chain-leaf.crt.pem"), "utf8");

test("legacy configurations remain disabled and enabled checks require authorized origins", () => {
  assert.equal(validateObservedRevocation().enabled, false);
  assert.equal(validateObservedRevocation().explicitlyDisabled, true);
  assert.deepEqual(validateObservedRevocation({ enabled: true }).allowedOrigins, []);
  assert.equal(validateObservedRevocation({ enabled: true }).enabled, true);
  assert.equal(validateObservedRevocation({ enabled: false, allowedOrigins: ["https://pki.example"] }).enabled, false);
  for (const origin of ["https://pki.example/a.crl", "http://u:p@pki.example", "file:///tmp/a", "https://pki.example/#fragment"]) {
    assert.throws(() => validateObservedRevocation({ enabled: true, allowedOrigins: [origin] }));
  }
  assert.deepEqual(validateObservedRevocation({ enabled: true, allowedOrigins: ["http://pki.example:8080"] }).allowedOrigins, ["http://pki.example:8080"]);
});

test("system trust is reloaded and Windows distrust is preserved for chain verification", async () => {
  let calls = 0;
  const run = (_executable, _args, options) => { calls++; assert.equal(options.shell, false); return { status: 0, stdout: JSON.stringify([cert]) }; };
  const thumbprint = new X509Certificate(cert).fingerprint.replace(/:/g, "").toLowerCase();
  const config = { enabled: true, trustAnchorFiles: [], intermediateFiles: [] };
  const windowsStores = () => ({ denied: new Map([[thumbprint, "unused"]]), ca: new Map(), root: new Map() });
  for (let i = 0; i < 2; i++) {
    const material = await loadTrustMaterial(config, { systemRoots: () => freshSystemRoots({ run }), platform: "win32", windowsStores });
    assert.deepEqual(material.deniedFingerprints, [thumbprint]);
    assert.equal(material.systemRoots.length, 1);
  }
  assert.equal(calls, 2);
});

test("trust bundles accept public certificates but reject private material and symlinks", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-observed-trust-"));
  try {
    const bundle = path.join(dir, "bundle.pem");
    fs.writeFileSync(bundle, cert + "\n" + cert);
    assert.equal(readCertificateBundle(bundle).length, 2);
    const roots = await loadTrustMaterial({ enabled: true, trustAnchorFiles: [bundle], intermediateFiles: [] }, { systemRoots: () => [cert], platform: "linux" });
    assert.equal(roots.roots.length, 1);
    assert.equal(roots.systemRoots.length, 0, "an explicit duplicate retains strict handling");
    fs.appendFileSync(bundle, "\n-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n");
    assert.throws(() => readCertificateBundle(bundle), /non-certificate/);
    const link = path.join(dir, "link.pem");
    try { fs.symlinkSync(bundle, link); } catch (_) { t.diagnostic("symlink creation unavailable on this host"); return; }
    assert.throws(() => readCertificateBundle(link), /symbolic link/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test("Windows distrust accompanies explicitly configured intermediates", async () => {
  const root = fs.readFileSync(path.join(__dirname, "../verify/fixtures/ca.crt.pem"), "utf8");
  const thumbprint = new X509Certificate(cert).fingerprint.replace(/:/g, "").toLowerCase();
  const config = { enabled: true, trustAnchorFiles: [], intermediateFiles: [path.join(__dirname, "../verify/fixtures/chain-leaf.crt.pem")] };
  const material = await loadTrustMaterial(config, { systemRoots: () => [root], platform: "win32", windowsStores: () => ({ denied: new Map([[thumbprint, cert]]), ca: new Map(), root: new Map() }) });
  assert.equal(material.systemRoots.length, 1);
  assert.equal(material.intermediates.length, 1);
  assert.deepEqual(material.deniedFingerprints, [thumbprint]);
});

test("platform and explicit trust stay separate for strict helper validation", async () => {
  const rootFile = path.join(__dirname, "../verify/fixtures/ca.crt.pem");
  const intermediateFile = path.join(__dirname, "../verify/fixtures/intermediate.crt.pem");
  const root = new X509Certificate(fs.readFileSync(rootFile)).toString();
  const intermediate = new X509Certificate(fs.readFileSync(intermediateFile));
  const thumbprint = intermediate.fingerprint.replace(/:/g, "").toLowerCase();
  const config = { enabled: true, trustAnchorFiles: [rootFile], intermediateFiles: [] };
  const material = await loadTrustMaterial(config, { systemRoots: () => [cert], platform: "win32", windowsStores: () => ({ denied: new Map(), ca: new Map([[thumbprint, intermediate.toString()]]), root: new Map() }) });
  assert.deepEqual(material.roots, [root]);
  assert.deepEqual(material.systemRoots, [cert]);
  assert.deepEqual(material.intermediates, []);
  assert.deepEqual(material.systemIntermediates, [intermediate.toString()]);
});

test("Windows CA entries in Node system certificates are intermediates unless also trusted in Root", async () => {
  const root = new X509Certificate(fs.readFileSync(path.join(__dirname, "../verify/fixtures/ca.crt.pem"))).toString();
  const intermediate = new X509Certificate(fs.readFileSync(path.join(__dirname, "../verify/fixtures/intermediate.crt.pem"))).toString();
  const thumbprint = new X509Certificate(intermediate).fingerprint.replace(/:/g, "").toLowerCase();
  const config = { enabled: true, trustAnchorFiles: [], intermediateFiles: [] };
  const ca = new Map([[thumbprint, intermediate]]);
  const options = { systemRoots: () => [root, intermediate], platform: "win32" };
  const material = await loadTrustMaterial(config, { ...options, windowsStores: () => ({ denied: new Map(), ca, root: new Map() }) });
  assert.deepEqual(material.systemRoots, [root]);
  assert.deepEqual(material.systemIntermediates, [intermediate]);
  const explicitlyTrusted = await loadTrustMaterial(config, { ...options, windowsStores: () => ({ denied: new Map(), ca, root: new Map([[thumbprint, intermediate]]) }) });
  assert.deepEqual(explicitlyTrusted.systemRoots, [root, intermediate]);
});

test("Windows trust enumeration reads Root, CA and Disallowed and validates their certificates", async () => {
  const parsed = new X509Certificate(cert);
  const item = { Thumbprint: parsed.fingerprint.replace(/:/g, ""), RawData: [...parsed.raw] };
  const stores = await freshWindowsIntermediates({ run: (_file, args) => {
    assert.match(args.at(-1), /'Root','CA','Disallowed'/);
    return { stdout: JSON.stringify({ Root: [item], CA: [item], Disallowed: [] }) };
  } });
  assert.equal(stores.root.size, 1);
  assert.equal(stores.ca.size, 1);
  await assert.rejects(() => freshWindowsIntermediates({ run: () => ({ stdout: JSON.stringify({ CA: [], Disallowed: [] }) }) }), /unavailable/);
});

test("counts normalized origins, preserving different schemes and non-default ports", () => {
  const { allowedOrigins } = validateObservedRevocation({ enabled: true,
    allowedOrigins: ["https://pki.example", "https://PKI.example:443/", "http://pki.example/", "https://pki.example:8443"] });
  assert.deepEqual(allowedOrigins, ["https://pki.example", "http://pki.example", "https://pki.example:8443"]);
});

test("reports the trust limit separately from a missing trust store", async () => {
  const config = { enabled: true, trustAnchorFiles: [], intermediateFiles: [] };
  const load = count => loadTrustMaterial(config, { platform: "linux", systemRoots: () => Array.from({ length: count }, (_, i) => "test-root-" + i) });
  assert.equal((await load(512)).systemRoots.length, 512);
  await assert.rejects(load(513), { code: "CERTOPS_TRUST_LIMITS_EXCEEDED" });
  await assert.rejects(load(0), /unavailable/);
});
