"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const path = require("node:path");
const { tmpdir } = require("node:os");
const { spawnSync } = require("node:child_process");
const oracle = require("../tests/e2e/helpers/certops-windows-installed-paths");
const { expectedObservedIisInstallation, inspectTls, joinInstalledReadback, selectSignedInstalledFiles, measureSignedIisInstalledMedia,
  measureAdmittedIisMedia } =
  require("./signed-iis-installed-lifetime.cjs");

const pem = name => fs.readFileSync(path.join(__dirname, "../packages/agent/src/verify/fixtures", name), "utf8");
const certificatePem = pem("san-only.crt.pem");
const cert = new X509Certificate(certificatePem);
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const thumbprint = cert.fingerprint.replaceAll(":", "");

function fixture() {
  const original = { hostPid: 41, workerPid: 42, hostFileTime: "01dd000000000000", workerFileTime: "01dd000000000010" };
  const app = "C:\\Program Files\\TokenTimerAgent\\app";
  const plan = { installedApp: app, configDir: "C:\\Program Files\\TokenTimerAgent\\state", original,
    preparedOrigin: "https://10.64.0.4:8443", caOptions: ["--use-system-ca", "--use-bundled-ca"] };
  const expected = expectedObservedIisInstallation(plan);
  const childArgs = [expected.node, ...expected.caOptions, expected.entry];
  const current = { scope: "windows-iis-admitted-media-readback-v1", hostFileTime: original.hostFileTime, workerFileTime: original.workerFileTime,
    pair: { hostId: original.hostPid, childId: original.workerPid, parentId: original.hostPid,
      hostSid: "S-1-5-18", childSid: "S-1-5-18", hostCreation: "original host start", childCreation: "original worker start",
      hostExe: expected.host, childExe: expected.node, serviceArgs: [expected.host, "--prepared-server-url", expected.preparedOrigin, ...childArgs],
      childArgs, environment: ["TOKENTIMER_AGENT_CONFIG_DIR=" + expected.config] } };
  const after = structuredClone(current);
  const events = [];
  const controller = new AbortController();
  const binding = { countAtPort: 1, siteBindingCount: 1, selector: "*:41443:owned.example.test", sslFlags: 1,
    store: "My", iisThumbprint: thumbprint, httpSysThumbprint: thumbprint };
  const controlPem = pem("leaf.crt.pem");
  const controlCertificate = new X509Certificate(controlPem);
  const controlThumbprint = controlCertificate.fingerprint.replaceAll(":", "");
  const controlBinding = { ...binding, selector: "*:42443:control.example.test",
    iisThumbprint: controlThumbprint, httpSysThumbprint: controlThumbprint };
  const options = { expected, oracle, signal: controller.signal, tls: { port: 41443, servername: "owned.example.test",
    certificatePem, expectedFingerprint: hash(cert.raw), owner: "owned-content" },
    controlTls: { port: 42443, servername: "control.example.test", certificatePem: controlPem,
      expectedFingerprint: hash(controlCertificate.raw), owner: "control-content" },
    evidence: { async read() { events.push("before"); return current; },
      async readBinding(endpoint) { events.push("binding"); return structuredClone(endpoint.port === 42443 ? controlBinding : binding); },
      async readAfterTls() { events.push("after"); return after; } },
    async probe() { events.push("tls"); return { fixture: true }; } };
  return { options, current, after, events, controller, binding, controlBinding, plan };
}

test("joins the pinned LocalSystem host and worker to SNI within the same protected readback", async () => {
  const { options, events, binding, controlBinding } = fixture();
  const result = await joinInstalledReadback(options);
  assert.deepEqual(events, ["before", "binding", "binding", "tls", "tls", "binding", "binding", "after"]);
  assert.deepEqual(result, { scope: "windows-iis-admitted-media-readback-v1", ...options.expected.original,
    binding, tls: { fixture: true }, control: { binding: controlBinding, tls: { fixture: true } }, nativeQualificationPassed: false });
});

test("reads the unchanged IIS control and consented binding within the same service lifetime", async () => {
  const { options, events, binding, controlBinding } = fixture();
  options.evidence.readBinding = async endpoint => {
    events.push(`binding:${endpoint.port}`);
    return structuredClone(endpoint === options.controlTls ? controlBinding : binding);
  };
  let changeControl = false;
  options.probe = async endpoint => {
    events.push(`tls:${endpoint.port}`);
    if (endpoint.port === 42443) {
      assert.equal(endpoint.owner, "control-content");
      assert.equal(endpoint.expectedFingerprint, options.controlTls.expectedFingerprint);
      if (changeControl) controlBinding.httpSysThumbprint = "A".repeat(40);
    }
    return { peer: endpoint.servername };
  };
  const observed = await joinInstalledReadback(options);
  assert.deepEqual(events, ["before", "binding:41443", "binding:42443", "tls:41443", "tls:42443",
    "binding:41443", "binding:42443", "after"]);
  assert.deepEqual(observed.control, { binding: controlBinding, tls: { peer: "control.example.test" } });
  assert.equal(observed.nativeQualificationPassed, false);
  changeControl = true;
  await assert.rejects(joinInstalledReadback(options), /selected IIS.SNI binding/);
  options.controlTls.port = options.tls.port;
  await assert.rejects(joinInstalledReadback(options), /distinct SNI name and port/);
});

test("refuses a missing or non-independent control before reading the process", async () => {
  for (const change of [opts => { delete opts.controlTls; },
    opts => { opts.controlTls.owner = opts.tls.owner; },
    opts => { opts.controlTls.expectedFingerprint = opts.tls.expectedFingerprint; }]) {
    const { options, events } = fixture();
    change(options);
    await assert.rejects(joinInstalledReadback(options), /IIS control must use a distinct/);
    assert.deepEqual(events, []);
  }
});

test("real loopback TLS verifies the pinned root, SNI, served DER and application bytes", async t => {
  for (const [prefix, servername, owner] of [
    ["leaf", "valid.example.com", "consented-application"],
    ["chain-leaf", "chain.example.com", "unchanged-control"],
  ]) {
    const certificatePem = pem(`${prefix}.crt.pem`);
    const expectedFingerprint = hash(new X509Certificate(certificatePem).raw);
    const server = https.createServer({ key: pem(`${prefix}.key.pem`),
      cert: prefix === "chain-leaf" ? pem("chain-leaf-fullchain.crt.pem") : certificatePem }, (request, response) => {
      if (request.url !== "/index.html" || request.socket.servername !== servername ||
          request.headers.host !== `${servername}:${server.address().port}`) response.writeHead(404).end();
      else response.end(owner);
    });
    t.after(() => new Promise(resolve => server.close(resolve)));
    await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
    const input = { port: server.address().port, servername, owner, expectedFingerprint, certificatePem,
      trustPem: pem("ca.crt.pem"), signal: AbortSignal.timeout(5000) };
    assert.deepEqual(await inspectTls(input), { peerFingerprintSha256: expectedFingerprint, ownedIisContent: true,
      applicationSha256: hash(owner), verifiedServername: servername });
    await assert.rejects(inspectTls({ ...input, expectedFingerprint: hash("another leaf") }), /different TLS certificate/);
    await assert.rejects(inspectTls({ ...input, owner: "other site" }), /unexpected application content/);
    await assert.rejects(inspectTls({ ...input, servername: "another.example.com" }), { code: "ERR_TLS_CERT_ALTNAME_INVALID" });
  }
});

test("refuses missing, substituted or unprotected service evidence before probing TLS", async () => {
  for (const [change, reason] of [
    [(frame) => { frame.pair.childSid = "S-1-5-19"; }, /S-1-5-18/],
    [(frame) => { frame.pair.childExe += ".other"; }, /executable identity/],
    [(frame) => { frame.pair.serviceArgs[1] += ".other"; }, /SCM argv/],
    [(frame) => { frame.pair.parentId = 7; }, /strictly equal/],
    [(frame) => { frame.workerFileTime = "01dd000000000020"; }, /original installed service/],
  ]) {
    const { current, options, events } = fixture();
    change(current);
    await assert.rejects(joinInstalledReadback(options), reason);
    assert.deepEqual(events, ["before"]);
  }
  const { options, events } = fixture();
  options.evidence.read = async () => { throw new Error("original media file digest differs"); };
  await assert.rejects(joinInstalledReadback(options), /media file digest/);
  assert.deepEqual(events, []);
});

test("IIS plan requires the bundled app and state paths and the reviewed bare controller and CA options", () => {
  const { plan } = fixture();
  for (const [change, reason] of [
    [{ installedApp: "C:\\ProgramData\\TokenTimerAgent\\app" }, /bundled IIS application/],
    [{ configDir: "C:\\ProgramData\\TokenTimerAgent\\state" }, /bundled IIS state/],
    [{ preparedOrigin: "https://10.64.0.4:8443/path" }, /controller origin/],
    [{ preparedOrigin: "http://10.64.0.4:8443" }, /controller origin/],
    [{ preparedOrigin: "https://officer@10.64.0.4:8443" }, /controller origin/],
    [{ caOptions: ["--require", "example.js"] }, /service CA arguments/],
    [{ caOptions: ["--use-system-ca", "--use-system-ca"] }, /service CA arguments/],
    [{ caOptions: ["--use-bundled-ca", "--use-openssl-ca"] }, /Conflicting IIS service CA arguments/],
  ]) assert.throws(() => expectedObservedIisInstallation({ ...plan, ...change }), reason);
  assert.deepEqual(expectedObservedIisInstallation({ ...plan, caOptions: [] }).caOptions, []);
});

test("IIS rejects a missing or changed prepared controller and a different SCM or child CA vector before TLS", async () => {
  for (const [name, change, reason] of [
    ["missing prepared origin", p => p.serviceArgs.splice(1, 2), /SCM argv/],
    ["changed prepared origin", p => { p.serviceArgs[2] = "https://10.64.0.5:8443"; }, /SCM argv/],
    ["changed SCM CA", p => { p.serviceArgs[4] = "--no-use-system-ca"; }, /SCM argv/],
    ["changed child CA", p => { p.childArgs[1] = "--no-use-system-ca"; }, /child argv/],
    ["reordered child CA", p => { [p.childArgs[1], p.childArgs[2]] = [p.childArgs[2], p.childArgs[1]]; }, /child argv/],
    ["path through another component", p => { p.childArgs[0] = p.childArgs[0].replace("\\runtime\\", "\\other\\..\\runtime\\"); }, /child argv/],
    ["legacy state", p => { p.environment = ["TOKENTIMER_AGENT_CONFIG_DIR=C:\\ProgramData\\TokenTimerAgent\\state"]; }, /state environment/],
  ]) {
    const { current, options, events } = fixture();
    change(current.pair);
    await assert.rejects(joinInstalledReadback(options), reason, name);
    assert.deepEqual(events, ["before"]);
  }
});

test("refuses a restart, altered SCM state, failed TLS or loss of custody", async () => {
  for (const [change, reason] of [
    [(frame) => { frame.workerFileTime = "01dd000000000020"; }, /lifetime changed/],
    [(frame) => { frame.pair.hostExe += ".other"; }, /executable identity/],
    [(frame) => { frame.pair.childCreation += "changed"; }, /command line or image changed/],
  ]) {
    const { after, options, events } = fixture();
    change(after);
    await assert.rejects(joinInstalledReadback(options), reason);
    assert.deepEqual(events, ["before", "binding", "binding", "tls", "tls", "binding", "binding", "after"]);
  }
  const { options, controller } = fixture();
  options.probe = async () => { throw new Error("different TLS identity"); };
  await assert.rejects(joinInstalledReadback(options), /different TLS/);
  options.probe = async () => { controller.abort(new Error("original guard exited")); };
  await assert.rejects(joinInstalledReadback(options), /guard exited/);
});

test("refuses duplicate or changed IIS bindings, disabled SNI and mismatched HTTP.sys before accepting a readback", async () => {
  for (const [name, value] of [["countAtPort", 2], ["siteBindingCount", 2], ["sslFlags", 0],
    ["httpSysThumbprint", "A".repeat(40)], ["selector", "*:41443:other.example.test"]]) {
    const { options, binding, events } = fixture();
    binding[name] = value;
    await assert.rejects(joinInstalledReadback(options), /selected IIS.SNI binding/);
    assert.deepEqual(events, ["before", "binding"]);
  }
  const { options, binding } = fixture();
  options.probe = async () => { binding.iisThumbprint = "A".repeat(40); };
  await assert.rejects(joinInstalledReadback(options), /selected IIS.SNI binding/);
});

test("only the exact installed files in the authenticated package are eligible for native readback", () => {
  const pairs = ["bin/tokentimer-agent-host-amd64.exe", "runtime/amd64/node.exe", "bin/tokentimer-agent.js",
    "src/index.js", "package.json", "src/capabilities/qualified-capabilities.json"];
  const sourceCommit = "a".repeat(40);
  const packageSha256 = "b".repeat(64);
  const version = "0.21.0-rc.2";
  const staged = { sourceCommit, packageSha256 };
  const inventory = { schemaVersion: 1, architecture: "amd64", sourceCommit, version, archive: { sha256: packageSha256 },
    files: pairs.map(path => ({ path: "package/" + path, sha256: hash(path), size: 42 })) };
  assert.deepEqual(selectSignedInstalledFiles(inventory, staged, version), pairs.map(relative => ({ relative, sha256: hash(relative) })));
  const wrong = ["x64", "0.20.0", "c".repeat(40)];
  for (const [idx, key] of ["architecture", "version", "sourceCommit"].entries()) {
    assert.throws(() => selectSignedInstalledFiles({ ...inventory, [key]: wrong[idx] }, staged, version));
  }
  assert.throws(() => selectSignedInstalledFiles(inventory, { ...staged, packageSha256: "d".repeat(64) }, version));
  assert.throws(() => selectSignedInstalledFiles({ ...inventory, files: inventory.files.slice(1) }, staged, version), /entry is unavailable/);
  assert.throws(() => selectSignedInstalledFiles({ ...inventory, files: [...inventory.files, inventory.files[0]] }, staged, version), /entry is unavailable/);
});

function stagedFixture(t) {
  const mediaStage = fs.mkdtempSync(path.join(tmpdir(), "tt-iis-staged-"));
  t.after(() => {
    for (const name of fs.readdirSync(mediaStage)) fs.unlinkSync(path.join(mediaStage, name));
    fs.rmdirSync(mediaStage);
  });
  const put = (name, value) => {
    const content = Buffer.from(typeof value === "string" ? value : JSON.stringify(value));
    fs.writeFileSync(path.join(mediaStage, name), content);
    return hash(content);
  };
  const source = "a".repeat(40), workflow = "b".repeat(40);
  const version = "0.21.0-rc.2";
  const stem = "tokentimer-agent-" + version + "-windows-amd64";
  const archiveSha256 = put(stem + ".tgz", "fixture archive");
  const policySha256 = put("launcher-policy.json", { version });
  const launcherSha256 = put("tokentimer-agent-launcher.exe", "fixture launcher");
  const selected = ["bin/tokentimer-agent-host-amd64.exe", "runtime/amd64/node.exe", "bin/tokentimer-agent.js",
    "src/index.js", "package.json", "src/capabilities/qualified-capabilities.json"];
  const inventory = { schemaVersion: 1, architecture: "amd64", sourceCommit: source, version, archive: { sha256: archiveSha256 },
    files: selected.map(name => ({ path: "package/" + name, sha256: hash(name), size: name.length })) };
  const inventorySha256 = put(stem + ".inventory.json", inventory);
  const pkg = { encryptedHandoffSha256: "5".repeat(64), sourceCommit: source, workflowCommit: workflow, runId: "10", runAttempt: "1", architecture: "amd64",
    disposition: "lab-only", launcherRequiredBeforeInstallation: true, archive: stem + ".tgz", archiveSha256,
    launcherPolicySha256: policySha256, inventorySha256, cmsSha256: put(stem + ".inventory.json.p7", "fixture CMS"),
    sbomSha256: put(stem + ".cdx.json", "fixture SBOM") };
  const launcher = { encryptedHandoffSha256: "6".repeat(64), sourceCommit: source, workflowCommit: workflow, runId: "20", runAttempt: "1", architecture: "amd64",
    disposition: "lab-only", launcher: "tokentimer-agent-launcher.exe", signedLauncherSha256: launcherSha256,
    packageWorkflowCommit: workflow, packageRunId: "10", packageRunAttempt: "1", packageArtifactId: "11", launcherPolicySha256: policySha256 };
  const receipt = { channel: "windows-amd64-fresh-install-lab-only", sourceCommit: source, workflowCommit: workflow,
    packageRun: "10", packageAttempt: "1", packageArtifactId: "11", packageArtifactDigest: "sha256:" + "1".repeat(64),
    packageSha256: archiveSha256, packageReceiptSha256: put("package-receipt.json", pkg),
    launcherRun: "20", launcherAttempt: "1", launcherArtifactId: "21", launcherArtifactDigest: "sha256:" + "2".repeat(64),
    launcherSha256, launcherReceiptSha256: put("launcher-receipt.json", launcher), policySha256, issuerSha256: "3".repeat(64),
    packagePublisherLeafSha256: "4".repeat(64), launcherPublisherLeafSha256: "4".repeat(64),
    packageOfflinePublisherNotAfterUtc: "2099-01-01T00:00:00Z" };
  const read = () => {
    const approved = Buffer.from(JSON.stringify(receipt));
    return measureSignedIisInstalledMedia({ mediaStage, approved, receiptSha256: hash(approved), version });
  };
  return { put, read, receipt, launcher, stem, archiveSha256, inventorySha256, selected, mediaStage, version };
}

test("the live intake verifier measures the eight standard IIS media and exact installed readback files", t => {
  const input = stagedFixture(t);
  assert.deepEqual(input.read(), { packageSha256: input.archiveSha256, inventorySha256: input.inventorySha256,
    files: input.selected.map(relative => ({ relative, sha256: hash(relative) })) });
  input.put(input.stem + ".inventory.json", { changed: true });
  assert.throws(input.read, /Staged digest mismatch/);
});

test("the live intake verifier rejects a calibration-publication launcher even with repinned outer bytes", t => {
  const input = stagedFixture(t);
  input.receipt.launcherReceiptSha256 = input.put("launcher-receipt.json",
    { ...input.launcher, launcherMode: "store-calibration-publication" });
  assert.throws(input.read, /requires the standard launcher/);
});

test("protected readback refuses a different installed-file selection even with the same package and inventory", t => {
  const { read, mediaStage, version, receipt, stem, archiveSha256, inventorySha256 } = stagedFixture(t);
  const approved = Buffer.from(JSON.stringify(receipt));
  const media = read();
  const staged = installedFilesSha256 => ({ memberIntake: { bytes: Buffer.from(JSON.stringify({
    liveStagedReadbackBase64: Buffer.from(JSON.stringify({ installedFilesSha256 })).toString("base64"),
  })) } });
  const inputs = { mediaStage, approved, admitted: { packageSha256: archiveSha256 },
    intake: { version, custodyReceiptSha256: hash(approved), files: { [stem + ".inventory.json"]: inventorySha256 } } };
  assert.deepEqual(measureAdmittedIisMedia({ ...inputs, memberRecords: staged(hash(JSON.stringify(media.files))) }), media);
  assert.throws(() => measureAdmittedIisMedia({ ...inputs, memberRecords: staged(hash("different installed file selection")) }),
    /differs from the original staged readback/);
});

test("admitted inventory bytes must match the package receipt and the installed-file consumer", t => {
  const input = stagedFixture(t);
  const media = input.read();
  const inventoryBytes = fs.readFileSync(path.join(input.mediaStage, input.stem + ".inventory.json"));
  const approved = Buffer.from(JSON.stringify(input.receipt));
  const memberRecords = {
    memberIntake: { bytes: Buffer.from(JSON.stringify({
      liveStagedReadbackBase64: Buffer.from(JSON.stringify({
        installedFilesSha256: hash(JSON.stringify(media.files)),
      })).toString("base64"),
    })) },
    inventoryRecord: { bytes: inventoryBytes, sha256: input.inventorySha256 },
  };
  const inputs = { mediaStage: input.mediaStage, approved, admitted: { packageSha256: input.archiveSha256 },
    intake: { version: input.version, custodyReceiptSha256: hash(approved),
      files: { [input.stem + ".inventory.json"]: input.inventorySha256 } }, memberRecords };
  assert.deepEqual(measureAdmittedIisMedia(inputs), media);
  const changed = Buffer.from(inventoryBytes);
  changed[changed.length - 1] ^= 1;
  assert.throws(() => measureAdmittedIisMedia({ ...inputs, memberRecords: { ...memberRecords,
    inventoryRecord: { bytes: changed, sha256: hash(changed) } } }), /differs from the package receipt/);
});

test("the live intake entry point rejects a path outside the protected role before returning evidence", () => {
  const result = spawnSync(process.execPath, [path.join(__dirname, "signed-iis-installed-lifetime.cjs"), "--verify-live-intake",
    "plan.json", "a".repeat(64), "media"], { encoding: "utf8" });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "");
});
