"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { verifyAcmeStoreMetadata, verifyAcmeStoreStaged, verifyAcmeStoreWindowsReadback,
  validatePreparedAcmeStoreObservation, verifyPreparedAcmeStoreCommand } = require("./certops-acme-store-media-intake.cjs");
const { acmeStorePrivateEntryLimits, readAcmeStorePrivateManifest, verifyAcmeStorePrivateStage } = require("./certops-acme-store-private-stage.cjs");
const { readAcmeStoreMemberHandoff } = require("./certops-acme-store-member-intake.cjs");
const { prepareAcmeStoreMemberContinuation, projectAcmeStoreBootstrap,
  verifyAcmeStoreBootstrapProjection } = require("../infra/certops-adcs/store-acme-member-continuation.cjs");
const { readAcmeStoreReceiverRequest, buildAcmeStoreReceiverManifest } = require("../infra/certops-adcs/store-acme-receiver-request.cjs");
const { prepareAcmeReceiverDispatch, verifyAcmeReceiverPreflight } = require("../infra/certops-adcs/store-acme-receiver-preflight.cjs");
const cpPython = require("../infra/certops-adcs/store-acme-python-runtime.json");
const ageProfile = require("../infra/certops-adcs/store-acme-age-runtime.json");
const { bindAcmeMemberRecipient } = require("../infra/certops-adcs/store-acme-receiver-recipient.cjs");
const { retainAcmeStoreOriginalBootstrap, retainAcmeStorePebbleStartup, verifyAcmeStoreBootstrapPrivateReadback,
  verifyAcmeStorePebbleStartupPrivateReadback } =
  require("../infra/certops-adcs/store-acme-receiver-private-readback.cjs");
const { readAcmeStagedPebblePlan, verifyHeldAcmeStagedReadback, bindHeldAcmeInstalledReadback } =
  require("../infra/certops-adcs/store-acme-staged-pebble.cjs");
const { verifyAcmeRetentionAdmission } = require("../infra/certops-adcs/store-acme-retention-admission.cjs");
const { createAcmeOriginalInterruption, runStagedAcmeProtectedReadiness } =
  require("../infra/certops-adcs/store-acme-original-interruption.cjs");
const { preflightProtectedAcmeMember, verifyProtectedAcmeMemberRoles } =
  require("../infra/certops-adcs/store-acme-protected-member-preflight.cjs");
const { createStoreCalibrationRetentionRoutes, openStoreCalibrationRetention } = require("../infra/certops-adcs/store-calibration-retention.cjs");
const { OWNED } = require("./windows-signing-targets.cjs");
const { qualifyCrashRecovery, verifyCrashRecovery, createRunDnsName } = require("../tests/e2e/helpers/certops-acme-store-native-qualification");

const hash = (data) => createHash("sha256").update(data).digest("hex");
const now = Date.parse("2030-01-01T00:00:00Z");
const sourceCommit = "a".repeat(40);
const packageWorkflowCommit = "b".repeat(40);
const launcherWorkflowCommit = "c".repeat(40);
const publisherIssuerSha256 = "e".repeat(64);
const publisherLeafSha256 = "d".repeat(64);
const publisherNotAfterUtc = "2030-01-02T00:00:00.0000000Z";
const version = "0.21.0-rc.2";

function custodyFixture() {
  return {
    sourceCommit, packageWorkflowCommit, launcherWorkflowCommit, channel: "windows-amd64-fresh-install-lab-only",
    issuerSha256: publisherIssuerSha256, packagePublisherLeafSha256: publisherLeafSha256,
    launcherPublisherLeafSha256: publisherLeafSha256, packageOfflinePublisherNotAfterUtc: publisherNotAfterUtc,
    packageRun: "120", packageAttempt: "2", packageArtifactId: "220", packageArtifactDigest: "sha256:" + "1".repeat(64),
    launcherRun: "321", launcherAttempt: "1", launcherArtifactId: "420", launcherArtifactDigest: "sha256:" + "2".repeat(64),
    packageReceiptSha256: "3".repeat(64), launcherReceiptSha256: "4".repeat(64),
    packageSha256: "5".repeat(64), launcherSha256: "6".repeat(64), policySha256: "7".repeat(64),
  };
}

function metadataFixture() {
  const receipt = custodyFixture();
  const raw = Buffer.from(JSON.stringify(receipt));
  const options = { receiptSha256: hash(raw), sourceCommit, version, packageWorkflowCommit, launcherWorkflowCommit, now };
  const workflowBase = "env:\n  PILOT_SOURCE: '" + sourceCommit + "'\n  PILOT_VERSION: '" + version +
    "'\n  PILOT_QUALIFICATION_PROFILE: 'acme-store'\n";
  const responses = new Map();
  const run = { head_repository: { full_name: "tokentimerch/tokentimer-core" }, head_branch: "main",
    event: "workflow_dispatch", status: "completed", conclusion: "success" };
  const fmt = (text) => ({ encoding: "base64", content: Buffer.from(text).toString("base64") });
  for (const sha of [sourceCommit, packageWorkflowCommit, launcherWorkflowCommit]) {
    responses.set("commits/" + sha, { sha, commit: { verification: { verified: true } } });
  }
  const packageWorkflow = ".github/workflows/windows-agent-signing-pilot.yml";
  const launcherWorkflow = ".github/workflows/windows-agent-launcher-signing-pilot.yml";
  const packagePath = "contents/" + packageWorkflow + "?ref=" + packageWorkflowCommit;
  const launcherPath = "contents/" + launcherWorkflow + "?ref=" + launcherWorkflowCommit;
  responses.set(packagePath, fmt(workflowBase));
  responses.set(launcherPath, fmt(workflowBase + "  PILOT_LAUNCHER_MODE: 'standard'\n"));
  responses.set("actions/runs/120/attempts/2", { ...run, head_sha: packageWorkflowCommit, id: 120, run_attempt: 2, path: packageWorkflow });
  responses.set("actions/runs/321/attempts/1", { ...run, head_sha: launcherWorkflowCommit, id: 321, run_attempt: 1, path: launcherWorkflow });
  for (const [id, runId, name, digest] of [[220, 120, "windows-amd64-pilot-sealed-2", receipt.packageArtifactDigest],
    [420, 321, "windows-amd64-launcher-sealed-1", receipt.launcherArtifactDigest]]) {
    responses.set("actions/artifacts/" + id, { id, workflow_run: { id: runId }, name,
      expired: false, expires_at: "2030-01-02T00:00:00Z", digest });
  }
  return { verify: () => verifyAcmeStoreMetadata(raw, { ...options, read: name => responses.get(name) }),
    responses, packagePath, launcherPath, workflowBase, fmt };
}

test("reads only the exact two protected workflows and still-live artifacts using the supplied reader", () => {
  const f = metadataFixture();
  assert.equal(f.verify().launcher.artifactId, "420");
  f.responses.get("actions/artifacts/420").expired = true;
  assert.throws(f.verify, /expired/);
  f.responses.get("actions/artifacts/420").expired = false;
  f.responses.get("actions/artifacts/220").expires_at = "2029-12-31T00:00:00Z";
  assert.throws(f.verify, /expired/);
  f.responses.delete(f.packagePath);
  assert.throws(f.verify);
});

test("rejects a different profile, source, or launcher mode even with matching artifact metadata", () => {
  const f = metadataFixture();
  const { responses: reads, packagePath, launcherPath, workflowBase: yaml, fmt } = f;
  reads.set(packagePath, fmt(yaml.replace("acme-store", "adcs-iis")));
  assert.throws(f.verify, /PILOT_QUALIFICATION_PROFILE/);
  reads.set(packagePath, fmt(yaml.replace(sourceCommit, "0".repeat(40))));
  assert.throws(f.verify, /exact reviewed package source/);
  reads.set(packagePath, fmt(yaml));
  reads.set(launcherPath, fmt(yaml + "  PILOT_LAUNCHER_MODE: 'store-calibration-publication'\n"));
  assert.throws(f.verify, /PILOT_LAUNCHER_MODE/);
  reads.set(launcherPath, fmt(yaml + "  PILOT_LAUNCHER_MODE: 'standard'\n  PILOT_LAUNCHER_MODE: 'standard'\n"));
  assert.throws(f.verify, /PILOT_LAUNCHER_MODE/);
});

function archiveTar() {
  if (process.platform !== "win32") return "tar";
  const candidate = path.join(process.env.SystemRoot, "System32", "tar.exe");
  assert.equal(fs.existsSync(candidate), true, "Windows bsdtar is required for drive-letter archive paths");
  return candidate;
}

function stagedFixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "acme-intake-fixture-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const work = path.join(root, "archive-source");
  const packageStage = path.join(root, "package-stage");
  fs.mkdirSync(packageStage);
  const stem = "tokentimer-agent-" + version + "-windows-amd64-qualification-acme-store";
  const archive = path.join(packageStage, stem + ".tgz");
  const inventory = path.join(packageStage, stem + ".inventory.json");
  const cms = path.join(packageStage, stem + ".inventory.json.p7");
  const sbom = path.join(packageStage, stem + ".cdx.json");
  const policyPath = path.join(packageStage, "launcher-policy.json");
  const launcherPath = path.join(root, "tokentimer-agent-launcher.exe");
  const packageReceiptPath = path.join(root, "package-receipt.json");
  const launcherReceiptPath = path.join(root, "launcher-receipt.json");
  const pack = () => execFileSync(archiveTar(), ["-czf", archive, "-C", work, "package"], { stdio: "pipe", timeout: 15000 });
  const files = ["bin/tokentimer-agent-host-amd64.exe", "runtime/amd64/node.exe", "bin/tokentimer-agent.js", "src/index.js",
    "package.json", "scripts/install-agent.ps1", "src/capabilities/qualified-capabilities.json", "src/capabilities/qualified-capabilities.generated.js"];
  const entries = files.map((file) => {
    const member = "package/" + file;
    const destination = path.join(work, member);
    const bytes = Buffer.from("intake fixture " + file);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    fs.writeFileSync(destination, bytes);
    return { path: member, size: bytes.length, sha256: hash(bytes) };
  });
  pack();
  fs.writeFileSync(cms, "local placeholder, CMS authentication is a separate operation");
  fs.writeFileSync(sbom, '{"bomFormat":"CycloneDX"}');
  const qualificationCapabilitiesSha256 = hash(entries.slice(-2).map(entry => entry.sha256).join("\n") + "\n");
  const options = { sourceCommit, version, packageWorkflowCommit, launcherWorkflowCommit, publisherIssuerSha256,
    qualificationCapabilitiesSha256, packageReceiptPath, launcherReceiptPath, packageStage, launcherPath, now };
  const custody = custodyFixture();
  const inventoryData = { schemaVersion: 1, sourceCommit, version, architecture: "amd64", files: entries,
    archive: { name: path.basename(archive), sha256: hash(fs.readFileSync(archive)) },
    sbom: { name: path.basename(sbom), sha256: hash(fs.readFileSync(sbom)) } };
  const pkg = { sourceCommit, architecture: "amd64", disposition: "lab-only", launcherRequiredBeforeInstallation: true,
    workflowCommit: packageWorkflowCommit, runId: custody.packageRun, runAttempt: custody.packageAttempt,
    encryptedHandoffSha256: "8".repeat(64), qualificationProfile: "acme-store", qualificationCapabilitiesSha256,
    archive: inventoryData.archive.name, archiveSha256: inventoryData.archive.sha256, sbomSha256: inventoryData.sbom.sha256,
    cmsSha256: hash(fs.readFileSync(cms)) };
  const launcher = { sourceCommit, architecture: "amd64", disposition: "lab-only", workflowCommit: launcherWorkflowCommit,
    runId: custody.launcherRun, runAttempt: custody.launcherAttempt, packageWorkflowCommit,
    packageRunId: custody.packageRun, packageRunAttempt: custody.packageAttempt, packageArtifactId: custody.packageArtifactId,
    encryptedHandoffSha256: "9".repeat(64), launcher: path.basename(launcherPath) };
  const pin = (name, value) => {
    const bytes = Buffer.from(JSON.stringify(value));
    fs.writeFileSync(name, bytes);
    return hash(bytes);
  };
  const policy = { sourceCommit, version, architecture: "amd64", publisherLeafSha256, publisherNotAfterUtc,
    upstreamRuntimePublisherLeafSha256: "f".repeat(64), installerSha256: entries.find(entry => entry.path === "package/scripts/install-agent.ps1").sha256,
    firstPartyLeaves: Object.fromEntries(OWNED.map(file => [file, publisherLeafSha256])) };
  const pe = Buffer.alloc(70);
  pe.write("MZ"); pe.writeUInt32LE(64, 0x3c); pe.writeUInt32LE(0x4550, 64); pe.writeUInt16LE(0x8664, 68);
  function refresh() {
    pkg.inventorySha256 = pin(inventory, inventoryData);
    for (const name of ["qualificationProfile", "qualificationCapabilitiesSha256", "archive", "archiveSha256",
      "inventorySha256", "cmsSha256"]) {
      policy[name] = pkg[name];
      launcher[name] = pkg[name];
    }
    custody.packageSha256 = pkg.archiveSha256;
    custody.policySha256 = pin(policyPath, policy);
    const launcherBytes = Buffer.concat([pe, Buffer.from(JSON.stringify(policy))]);
    fs.writeFileSync(launcherPath, launcherBytes);
    custody.launcherSha256 = hash(launcherBytes);
    launcher.signedLauncherSha256 = custody.launcherSha256;
    pkg.launcherPolicySha256 = custody.policySha256;
    launcher.launcherPolicySha256 = custody.policySha256;
  }
  function stagedInput(overrides) {
    custody.packageReceiptSha256 = pin(packageReceiptPath, pkg);
    custody.launcherReceiptSha256 = pin(launcherReceiptPath, launcher);
    const raw = Buffer.from(JSON.stringify(custody));
    return { raw, opts: { ...options, receiptSha256: hash(raw), ...overrides } };
  }
  function verify(overrides) {
    const { raw, opts } = stagedInput(overrides);
    return verifyAcmeStoreStaged(raw, opts);
  }
  refresh();
  return { verify, stagedInput, refresh, pkg, launcher, policy, cms, work, archive, inventoryData, pack, launcherPath };
}

test("joins a real local TGZ to the custody tuple and only emits staged byte evidence", (t) => {
  const f = stagedFixture(t);
  const intake = f.verify();
  assert.equal(intake.scope, "acme-store-standard-staged-bytes");
  assert.equal(intake.inventorySha256, f.pkg.inventorySha256);
  assert.equal(intake.cmsSha256, f.pkg.cmsSha256);
  assert.equal(Object.keys(intake.installedFileSha256).length, 7);
  assert.equal(intake.nativeQualificationPassed, undefined);
  assert.equal(intake.installationAuthorized, undefined);
});

test("refuses changed receipt ties, source, standard launch mode and expired publisher admission", (t) => {
  const f = stagedFixture(t);
  assert.throws(() => f.verify({ sourceCommit: "0".repeat(40) }), /reviewed Core source/);
  assert.throws(() => f.verify({ launcherWorkflowCommit: "0".repeat(40) }), /launcher signing workflow/);
  assert.throws(() => f.verify({ publisherIssuerSha256: "0".repeat(64) }), /publisher issuer/);
  assert.throws(() => f.verify({ now: Date.parse("2030-01-02T00:00:00Z") }), /expired/);
  f.launcher.launcherMode = "store-preparation";
  assert.throws(() => f.verify(), /standard launcher/);
  delete f.launcher.launcherMode;
  f.launcher.cmsSha256 = "0".repeat(64);
  assert.throws(() => f.verify(), /receipts differ: cmsSha256/);
  f.pkg.qualificationProfile = "adcs-proof-only";
  assert.throws(() => f.verify(), /reviewed ACME Store archive/);
});

test("refuses stale CMS and an internally different archive even after outer fixture digests agree", (t) => {
  const f = stagedFixture(t);
  const cms = fs.readFileSync(f.cms);
  fs.writeFileSync(f.cms, "changed CMS");
  assert.throws(() => f.verify(), /Staged digest mismatch/);
  fs.writeFileSync(f.cms, cms);
  fs.writeFileSync(path.join(f.work, "package/src/index.js"), "fixture substitution");
  f.pack();
  const alteredSha = hash(fs.readFileSync(f.archive));
  f.pkg.archiveSha256 = alteredSha;
  f.inventoryData.archive.sha256 = alteredSha;
  f.refresh();
  assert.throws(() => f.verify(), /Inventory file content mismatch/);
});

test("staged media and offline proof never open native ACME qualification", async () => {
  await assert.rejects(qualifyCrashRecovery(), /real observation and action drainage are not qualified/);
});

test("signature and SCM readback require the disposable Windows host before reading media", () => {
  const previous = process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST;
  delete process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST;
  try {
    assert.throws(() => verifyAcmeStoreWindowsReadback(), /authorized disposable Windows host/);
  } finally {
    if (previous !== undefined) process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST = previous;
  }
});

function privateStageFixture(t) {
  const fixture = stagedFixture(t);
  const { raw: custodyBytes, opts: custody } = fixture.stagedInput();
  const stage = path.join(path.dirname(custody.packageStage), "private-acme-stage");
  fs.mkdirSync(stage);
  for (const item of fs.readdirSync(custody.packageStage).map(name => path.join(custody.packageStage, name))) {
    fs.copyFileSync(item, path.join(stage, path.basename(item)));
  }
  for (const item of [custody.launcherPath, custody.launcherReceiptPath, custody.packageReceiptPath]) {
    fs.copyFileSync(item, path.join(stage, path.basename(item)));
  }
  // Fixture bytes exercise the pinned readback only. Neither program is launched.
  const toolReceipt = { schema: "certops-pebble-windows-build-v1", module: "github.com/letsencrypt/pebble/v2",
    version: "v2.8.0", moduleSum: "h1:" + Buffer.alloc(32, 7).toString("base64"), goVersion: "go1.25.13",
    goos: "windows", goarch: "amd64", files: {} };
  for (const name of ["pebble.exe", "pebble-challtestsrv.exe"]) {
    const bytes = Buffer.from("offline tool binding fixture " + name);
    fs.writeFileSync(path.join(stage, name), bytes);
    toolReceipt.files[name] = { packagePath: `${toolReceipt.module}/cmd/${name.slice(0, -4)}`, sha256: hash(bytes) };
  }
  const toolBytes = Buffer.from(JSON.stringify(toolReceipt));
  fs.writeFileSync(path.join(stage, "pebble-build-receipt.json"), toolBytes);
  const expectedReceiver = { memberVmId: "11111111-1111-4111-8111-111111111111", preparationSha256: "1".repeat(64),
    receiverRunId: "345", receiverAttempt: "1", recipientSha256: "2".repeat(64), expiresAt: "2030-01-01T08:00:00Z" };
  const manifest = { schema: "certops-acme-store-private-media-v1", ...expectedReceiver, sourceCommit, version,
    mediaReceiptSha256: custody.receiptSha256, toolsReceiptSha256: hash(toolBytes),
    entries: Object.fromEntries(fs.readdirSync(stage).map(name => [name, hash(fs.readFileSync(path.join(stage, name)))])) };
  function input(options = {}) {
    const manifestBytes = Buffer.from(JSON.stringify(manifest));
    return { manifestBytes, approvedManifestSha256: hash(manifestBytes), expectedReceiver,
      approvedToolsReceiptSha256: hash(toolBytes), custody, now, ...options };
  }
  const verify = options => verifyAcmeStorePrivateStage({ stage, custodyBytes, ...input(options) });
  return { manifest, stage, verify, input, expectedReceiver, custodyBytes };
}

test("a separate ACME private inventory joins the original receiver, two signed-media receipts and pinned Pebble build bytes", t => {
  const f = privateStageFixture(t);
  assert.equal(Object.keys(acmeStorePrivateEntryLimits(version)).length, 11);
  assert.deepEqual(readAcmeStorePrivateManifest(f.input()).limits, acmeStorePrivateEntryLimits(version));
  const proof = f.verify();
  assert.equal(proof.scope, "acme-store-private-staged-bytes");
  assert.equal(proof.media.scope, "acme-store-standard-staged-bytes");
  assert.equal(proof.tools.version, "v2.8.0");
  assert.equal(proof.tools.fileSha256["pebble.exe"], f.manifest.entries["pebble.exe"]);
  assert.throws(() => f.verify({ approvedManifestSha256: "0".repeat(64) }), /approved ACME private manifest changed/i);
  assert.throws(() => f.verify({ expectedReceiver: { ...f.expectedReceiver, receiverRunId: "346" } }), /approved receiver/);
  assert.throws(() => f.verify({ now: Date.parse(f.expectedReceiver.expiresAt) }), /lease expired/);
  assert.throws(() => f.verify({ approvedToolsReceiptSha256: "0".repeat(64) }), /approved receiver, media or tools/);
  fs.writeFileSync(path.join(f.stage, "native-role.json"), "Calibration object outside the ACME scope");
  assert.throws(f.verify, /exact ACME stage inventory/);
});

test("the approved Pebble build still rejects tool substitution when the new stage and outer inventory agree", t => {
  const f = privateStageFixture(t);
  const substitute = Buffer.from("substituted executable");
  fs.writeFileSync(path.join(f.stage, "pebble.exe"), substitute);
  assert.throws(f.verify, /Staged ACME entry differs/);
  f.manifest.entries["pebble.exe"] = hash(substitute);
  assert.throws(f.verify, /Pebble build receipt differs/);
});

test("the ACME member handoff requires the externally approved bytes, same receiver and live lease", t => {
  const f = privateStageFixture(t);
  const details = f.input();
  const custody = Object.fromEntries(["receiptSha256", "sourceCommit", "version", "packageWorkflowCommit",
    "launcherWorkflowCommit", "publisherIssuerSha256", "qualificationCapabilitiesSha256"]
    .map(name => [name, details.custody[name]]));
  const envelope = {
    schema: "certops-acme-store-member-handoff-v1",
    memberResourceId: "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/tt-certops-345-1/providers/Microsoft.Compute/virtualMachines/windows-agent",
    receiver: f.expectedReceiver, manifestBase64: details.manifestBytes.toString("base64"),
    approvedManifestSha256: details.approvedManifestSha256, approvedToolsReceiptSha256: details.approvedToolsReceiptSha256,
    custodyReceiptBase64: f.custodyBytes.toString("base64"), custody,
    recipientRecordSha256: "3".repeat(64), ciphertextSha256: "4".repeat(64),
    publisherProfileEku: "1.3.6.1.4.1.311.97.111.222.333",
  };
  const raw = Buffer.from(JSON.stringify(envelope));
  const accepted = readAcmeStoreMemberHandoff(raw, hash(raw), now);
  assert.deepEqual(accepted.plan.entries, f.manifest.entries);
  assert.equal(accepted.plan.ciphertextSha256, envelope.ciphertextSha256);
  assert.equal(accepted.plan.recipientRecordSha256, envelope.recipientRecordSha256);
  assert.throws(() => readAcmeStoreMemberHandoff(raw, "0".repeat(64), now), /externally approved/);
  assert.throws(() => readAcmeStoreMemberHandoff(raw, hash(raw), Date.parse(f.expectedReceiver.expiresAt)), /live UTC lease/);
  for (const [change, message] of [
    [{ receiver: { ...f.expectedReceiver, receiverAttempt: "2" } }, /freshly approved/],
    [{ receiver: { ...f.expectedReceiver, receiverRunId: "346" } }, /approved receiver/],
    [{ memberResourceId: envelope.memberResourceId.replace(/windows-agent$/, "domain-ca") }, /regular expression/],
    [{ custodyReceiptBase64: Buffer.from("other custody").toString("base64") }, /media custody changed/],
    [{ stageReady: true }, /Unexpected protected ACME handoff fields/],
  ]) {
    const refused = Buffer.from(JSON.stringify({ ...envelope, ...change }));
    assert.throws(() => readAcmeStoreMemberHandoff(refused, hash(refused), now), message);
  }
  const cli = execFileSync(process.execPath, [path.join(__dirname, "certops-acme-store-member-intake.cjs"),
    "--plan", hash(raw)], { input: raw.toString("base64") + "\n", encoding: "utf8", timeout: 10000 });
  assert.deepEqual(JSON.parse(cli), accepted.plan);
  assert.throws(() => execFileSync(process.execPath, [path.join(__dirname, "certops-acme-store-member-intake.cjs"),
    "--verify-staged", hash(raw), f.stage, process.execPath, process.execPath], {
    input: raw.toString("base64") + "\n", encoding: "utf8", timeout: 10000, stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, CERTOPS_WINDOWS_DISPOSABLE_HOST: "" },
  }), error => error.status === 1 && error.stderr.trim() === "ACME member intake refused");
});

function continuationFixture() {
  const subscriptionId = "11111111-1111-4111-8111-111111111111";
  const memberVmId = "22222222-2222-4222-8222-222222222222";
  const receiverRunId = "900", receiverArtifactId = "901", workflowCommit = "f".repeat(40);
  const roleGuid = "33333333-3333-4333-8333-333333333333";
  const custodyBytes = Buffer.from(JSON.stringify(custodyFixture()));
  const custody = { receiptSha256: hash(custodyBytes), sourceCommit, version, packageWorkflowCommit, launcherWorkflowCommit,
    publisherIssuerSha256, qualificationCapabilitiesSha256: "8".repeat(64) };
  const prepared = { scope: "store-preparation-inputs-only", resourceGroup: "tt-certops-123-1",
    memberVmId, registrationDigest: "1".repeat(64), preparationDigest: "2".repeat(64), expiresAt: "2030-01-01T01:00:00.0000000+00:00",
    prepareRunId: "123", prepareAttempt: "1", mediaSource: sourceCommit, custodyDigest: custody.receiptSha256 };
  const registration = { resourceGroup: prepared.resourceGroup, expiresAt: prepared.expiresAt, subscriptionSha256: hash(subscriptionId),
    runId: prepared.prepareRunId, runAttempt: prepared.prepareAttempt, mediaSourceCommit: sourceCommit, mediaReceiptSha256: custody.receiptSha256 };
  const publicRecipient = "age1" + "q".repeat(58);
  const expectedReceiver = { memberVmId, preparationSha256: prepared.preparationDigest, receiverRunId, receiverAttempt: "1",
    recipientSha256: hash(publicRecipient), expiresAt: prepared.expiresAt };
  const entries = Object.fromEntries(Object.keys(acmeStorePrivateEntryLimits(version)).sort().map(name => [name, hash(name)]));
  const approvedToolsReceiptSha256 = entries["pebble-build-receipt.json"];
  const manifestBytes = Buffer.from(JSON.stringify({ schema: "certops-acme-store-private-media-v1", ...expectedReceiver,
    sourceCommit, version, mediaReceiptSha256: custody.receiptSha256, toolsReceiptSha256: approvedToolsReceiptSha256, entries }));
  const manifestSha256 = hash(manifestBytes);
  const runtime = {
    node: { archiveSha256: hash("node executable archive"), executableSha256: hash("node executable") },
    python: { archiveSha256: cpPython.archiveSha256, executableSha256: cpPython.executableSha256 },
  };
  const ageSha256 = ageProfile.ageSha256;
  const requestBytes = Buffer.from(JSON.stringify({ schema: "certops-acme-store-receiver-request-v1", custody,
    member: { memberVmId, preparationSha256: prepared.preparationDigest, expiresAt: prepared.expiresAt },
    entries, approvedToolsReceiptSha256, runtime, ageSha256,
    retention: { scope: "certops-acme-native-retention-only-v1", controllerVmId: "79797979-7979-4779-8779-797979797979" },
    publisherProfileEku: "1.3.6.1.4.1.311.97.111.222.333" }));
  const requestSha256 = hash(requestBytes);
  const runDirectory = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-" + "c".repeat(32);
  const memberResourceId = "/subscriptions/" + subscriptionId + "/resourceGroups/" + prepared.resourceGroup +
    "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  const receiver = { scope: "store-private-media-receiver-infrastructure", workflowCommit,
    acmeApproval: { runId: receiverRunId, attempt: "1", reviewer: "tokentimerch", manifestSha256: requestSha256 },
    prepareRunId: prepared.prepareRunId, prepareAttempt: "1", registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest, mediaReceiptSha256: prepared.custodyDigest, resourceGroup: prepared.resourceGroup,
    memberVmId, expiresAt: prepared.expiresAt, receiverReaderGranted: false, mediaTransferred: false, qualificationPassed: false,
    blobHostname: "ttstore123456789abcd.blob.core.windows.net", endpointPrivateAddress: "10.64.0.8", memberPrincipalSha256: "b".repeat(64) };
  const originalRecipient = { scope: "acme-store-member-recipient-readback-v1", manifestSha256,
    recipientSha256: expectedReceiver.recipientSha256, recipientRecordSha256: "c".repeat(64), ageSha256, possessionVerified: true,
    publicRecipient, archiveSha256: ageProfile.archiveSha256, keygenSha256: ageProfile.keygenSha256,
    roleAclSha256: hash("role ACL fixture"), identityAclSha256: hash("AGE identity ACL fixture") };
  const bootstrap = { scope: "acme-store-member-bootstrap-readback-v1", requestSha256, receiverRunId, receiverAttempt: "1",
    preparationSha256: prepared.preparationDigest, memberVmId, expiresAt: prepared.expiresAt, windowsBuild: "20348",
    architecture: "x64", runDirectory, recipient: originalRecipient,
    runtime: Object.fromEntries(Object.entries(runtime).map(([name, pin]) => [name, {
      ...pin, path: runDirectory + "\\tools\\" + name + "\\" + name + ".exe",
    }])) };
  const run = { id: Number(receiverRunId), run_attempt: 1, repository: { id: 1198826052 }, head_repository: { id: 1198826052 },
    event: "workflow_dispatch", head_branch: "main", head_sha: workflowCommit, status: "completed", conclusion: "success",
    path: ".github/workflows/certops-adcs-store-private-receiver.yml", display_title: "Store receiver / ACME " + requestSha256 };
  const pack = files => execFileSync(process.platform === "win32" ? "python" : "python3", ["-I", "-c",
    "import io,json,sys,zipfile\nb=io.BytesIO()\nwith zipfile.ZipFile(b,'w') as z:\n for n,v in json.load(sys.stdin).items(): z.writestr(n,v)\nsys.stdout.buffer.write(b.getvalue())"],
  { input: JSON.stringify(files), timeout: 10000 });
  const record = value => {
    const bytes = Buffer.from(JSON.stringify(value));
    return { bytes, sha256: hash(bytes) };
  };

  const dispatch = { GITHUB_ACTIONS: "true", GITHUB_RUN_ID: receiverRunId, GITHUB_RUN_ATTEMPT: "1",
    GITHUB_REPOSITORY: "tokentimerch/tokentimer-core", GITHUB_REPOSITORY_ID: "1198826052",
    GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_REF: "refs/heads/main", GITHUB_SHA: workflowCommit, GITHUB_WORKFLOW_SHA: workflowCommit,
    GITHUB_WORKFLOW_REF: "tokentimerch/tokentimer-core/" + run.path + "@refs/heads/main", GH_TOKEN: "offline-fixture-token",
    STORE_REVIEWED_WORKFLOW_SHA: workflowCommit, STORE_PREPARE_WORKFLOW_SHA: "1".repeat(40), STORE_PREPARE_RUN_ID: prepared.prepareRunId,
    STORE_PREPARE_ATTEMPT: prepared.prepareAttempt, STORE_REGISTRATION_ARTIFACT_ID: "987", STORE_PREPARATION_ARTIFACT_ID: "988",
    STORE_MEDIA_SOURCE: sourceCommit, STORE_MEDIA_RECEIPT_SHA: custody.receiptSha256,
    STORE_CALIBRATION_MANIFEST_SHA256: requestSha256, STORE_CALIBRATION_TRANSFER_BUNDLE: "acme-store:" +
      JSON.stringify({ requestBase64: requestBytes.toString("base64"), custodyReceiptBase64: custodyBytes.toString("base64") }) };
  function preflight(change = {}) {
    const signal = AbortSignal.timeout(10000);
    return verifyAcmeReceiverPreflight({ ...dispatch, ...change.env }, { signal, clock: () => now,
      read: async (route, observedSignal) => {
        assert.equal(observedSignal, signal);
        return { ["/actions/runs/" + receiverRunId]: { ...run, status: "in_progress", ...change.run },
          ["/actions/runs/" + receiverRunId + "/approvals"]: [{ state: "approved", user: { login: "tokentimerch" },
            environments: [{ name: "certops-adcs-lab" }] }] }[route];
      },
      verifyPreparation: async (stock, workflow, mode) => {
        assert.equal(stock.STORE_CALIBRATION_TRANSFER_BUNDLE, undefined);
        assert.equal(stock.STORE_CALIBRATION_MANIFEST_SHA256, undefined);
        assert.equal(workflow, run.path);
        assert.equal(mode, "standard");
        return { prepared: { ...prepared, ...change.prepared }, registration };
      }, readMedia: name => metadataFixture().responses.get(name),
    });
  }

  function act(change = {}) {
    const canonicalReceiver = record({ ...receiver, ...change.receiver });
    const receiverRecord = change.receiverPrefix ? {
      bytes: Buffer.concat([Buffer.from(change.receiverPrefix), canonicalReceiver.bytes.subarray(1)]),
      sha256: hash(change.receiverPrefix + canonicalReceiver.bytes.toString().slice(1)),
    } : canonicalReceiver;
    const privateBytes = Buffer.from(JSON.stringify({ ...bootstrap, ...change.bootstrap }));
    const projection = { ...projectAcmeStoreBootstrap(Buffer.from(JSON.stringify(bootstrap)),
      { approval: receiver.acmeApproval, receiver, request: JSON.parse(requestBytes), now },
      { runId: receiverRunId, attempt: "1" }), bootstrapSha256: hash(privateBytes), ...change.projection };
    const zip = pack({ "store-private-media-receiver.json": receiverRecord.bytes.toString(),
      "store-acme-member-bootstrap-public.json": change.projectionText ?? JSON.stringify(projection),
      ...(change.includePrivateInZip ? { "store-acme-member-bootstrap.json": privateBytes.toString() } : {}) });
    const artifact = { id: Number(receiverArtifactId), name: "disposable-store-private-receiver-" + receiverRunId + "-1",
      expired: false, expires_at: "2030-01-01T01:00:00Z", digest: "sha256:" + hash(zip), size_in_bytes: zip.length,
      workflow_run: { id: Number(receiverRunId), repository_id: 1198826052, head_repository_id: 1198826052,
        head_branch: "main", head_sha: workflowCommit }, ...change.artifact };
    const ciphertextSha256 = "e".repeat(64), ciphertextBytes = 12345, blobName = "store-calibration-" + ciphertextSha256 + ".age";
    const seal = { scope: "store-calibration-local-sealed-handoff-v1", receiverRun: receiverRunId + "/1", receiverArtifactId,
      receiverReceiptSha256: receiverRecord.sha256, memberVmId, recipientSha256: expectedReceiver.recipientSha256,
      recipientReceiptSha256: originalRecipient.recipientRecordSha256, manifestSha256, leaseExpiresUtc: prepared.expiresAt,
      transferred: false, ciphertextSha256, ciphertextBytes, blobName };
    const containerId = memberResourceId.split("/providers/")[0] + "/providers/Microsoft.Storage/storageAccounts/" +
      receiver.blobHostname.split(".")[0] + "/blobServices/default/containers/store-media";
    const roleId = containerId + "/providers/Microsoft.Authorization/roleAssignments/" + roleGuid;
    const sendPlan = record({ scope: "store-private-p2s-approved-send-inputs-v1",
      lease: { subscriptionId, group: prepared.resourceGroup, run: prepared.prepareRunId, attempt: "1", createdAt: "2029-12-31T21:00:00Z",
        memberVmId, expiresAt: prepared.expiresAt, registrationSha256: prepared.registrationDigest,
        preparationSha256: prepared.preparationDigest, custodyDigest: prepared.custodyDigest },
      writer: { roleId, containerId, ...change.writer },
      handoffSha256: "7".repeat(64), ciphertextSha256, ciphertextBytes, blobName, ...change.sendPlan });
    const put = record({ scope: "store-calibration-ciphertext-create-only-v1", receiverRunId, manifestSha256, blobName,
      handoffCiphertextSha256: ciphertextSha256, ciphertextBytes, httpStatus: 201, planSha256: "7".repeat(64), ...change.put });
    const absent = record({ scope: "store-calibration-writer-absence-independent-v1", sendPlanSha256: sendPlan.sha256,
      roleId, absent: true, armCode: "RoleAssignmentNotFound", utc: "2029-12-31T23:55:00Z", ...change.absent });
    const media = metadataFixture().responses;
    const signal = change.signal ?? AbortSignal.timeout(60000);
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const storeId = hash(publicKey.export({ type: "spki", format: "der" }));
    const retentionBinding = acmeRetentionBinding({ prepared, receiver, subscriptionId }, { entries });
    const contentSha256 = hash(privateBytes);
    const receiptId = hash(JSON.stringify({ stream: "native", binding: retentionBinding, storeId, contentSha256 }));
    const originalFlush = { receiptId, contentSha256, storeId, flushCompleted: true };
    const { native } = openStoreCalibrationRetention({ binding: retentionBinding, publicKey, key: publicKey, storeId,
      async post(route, query, host, active) {
        assert.equal(route, "/v1/store-native/reopen");
        assert.equal(host, null);
        assert.equal(query.receiptId, receiptId);
        active.throwIfAborted();
        const reopened = change.privateBytes ?? privateBytes;
        const proof = { receiptId, storeId, nonce: change.stalePrivateSignature ? "d".repeat(64) : query.nonce,
          contentSha256: hash(reopened) };
        return { bytes: reopened.toString("base64"), signature: sign(null, Buffer.from(JSON.stringify(proof)), privateKey).toString("base64") };
      },
    });
    const privateRetention = { retentionBinding, originalFlush, native, approvedSignerSha256: storeId, ...change.privateRetention };
    return prepareAcmeStoreMemberContinuation({ requestBytes, requestSha256, receiverRunId, receiverArtifactId,
      receiverReceiptSha256: receiverRecord.sha256, workflowCommit, prepared, registration, subscriptionId, custodyBytes,
      transfer: { sealed: record({ ...seal, ...change.seal }), sendPlan, put, absent }, signal, clock: () => now }, {
      read: async (route, requestSignal) => {
        assert.equal(requestSignal, signal);
        return { ["/actions/runs/" + receiverRunId]: { ...run, ...change.run },
          ["/actions/runs/" + receiverRunId + "/approvals"]: [{ state: "approved", user: { login: "tokentimerch" },
            environments: [{ name: "certops-adcs-lab" }] }],
          ["/actions/runs/" + receiverRunId + "/attempts/1/jobs?per_page=100"]: { total_count: 1, jobs: [{ name: "receiver",
            run_id: Number(receiverRunId), run_attempt: 1, head_sha: workflowCommit, status: "completed", conclusion: "success", ...change.job }] },
          ["/commits/" + workflowCommit]: { sha: workflowCommit, commit: { verification: { verified: !change.unverifiedCommit } } },
          ["/actions/artifacts/" + receiverArtifactId]: artifact }[route];
      },
      download: async (id, proof, requestSignal) => {
        assert.equal(id, receiverArtifactId);
        assert.equal(proof, artifact);
        assert.equal(requestSignal, signal);
        return change.zip ?? zip;
      },
      readMedia: route => change.expiredMedia && route === "actions/artifacts/220" ? { ...media.get(route), expired: true } : media.get(route),
      privateRetention: change.missingPrivateRetention ? undefined : privateRetention,
    });
  }

  return { act, preflight, approval: receiver.acmeApproval, bootstrap, receiver, runDirectory, memberResourceId, subscriptionId, expiry: prepared.expiresAt,
    originalRecipient, runtime: bootstrap.runtime, requestBytes, requestSha256, custodyBytes, prepared, manifestBytes, expectedReceiver };
}

function acmeRetentionBinding({ prepared, receiver, subscriptionId }, request) {
  return {
    scope: "certops-acme-retention-binding-v1",
    archiveSha256: Object.entries(request.entries).find(([name]) => name.endsWith(".tgz"))[1],
    preparationSha256: prepared.preparationDigest, requestSha256: receiver.acmeApproval.manifestSha256,
    workflowCommit: receiver.workflowCommit, receiverRunId: receiver.acmeApproval.runId, receiverAttempt: receiver.acmeApproval.attempt,
    subscriptionId, resourceGroup: receiver.resourceGroup, memberVmId: receiver.memberVmId,
    controllerVmId: "79797979-7979-4779-8779-797979797979", createdUnixMs: now - 3600000,
    expiresUnixMs: Date.parse(prepared.expiresAt),
  };
}

test("ACME approval precedes the receiver run and the manifest uses only observed attempt identities", async () => {
  const f = continuationFixture();
  const request = readAcmeStoreReceiverRequest(f.requestBytes, f.requestSha256, f.prepared, now);
  assert.equal(request.receiverRunId, undefined);
  assert.equal(request.recipientSha256, undefined);
  const observed = { runId: f.expectedReceiver.receiverRunId, attempt: "1", recipientSha256: f.expectedReceiver.recipientSha256 };
  const result = buildAcmeStoreReceiverManifest(request, observed, now);
  assert.deepEqual(bindAcmeMemberRecipient({ requestBytes: f.requestBytes, requestSha256: f.requestSha256,
    prepared: f.prepared, runId: observed.runId, recipient: f.originalRecipient.publicRecipient, now }),
  { manifestSha256: result.manifestSha256, recipientSha256: observed.recipientSha256 });
  assert.deepEqual(result.manifestBytes, f.manifestBytes);
  assert.notEqual(buildAcmeStoreReceiverManifest(request, { ...observed, runId: "911" }, now).manifestSha256, result.manifestSha256);
  assert.throws(() => buildAcmeStoreReceiverManifest(request, { ...observed, attempt: "2" }, now));
  const premature = Buffer.from(JSON.stringify({ ...request, manifestBase64: result.manifestBytes.toString("base64") }));
  assert.throws(() => readAcmeStoreReceiverRequest(premature, hash(premature), f.prepared, now), /Unexpected protected/);
  for (const field of ["archiveSha256", "executableSha256"]) {
    const alternate = Buffer.from(JSON.stringify({ ...request, runtime: { ...request.runtime,
      python: { ...request.runtime.python, [field]: hash(field) } } }));
    assert.throws(() => readAcmeStoreReceiverRequest(alternate, hash(alternate), f.prepared, now), /CPython profile differs/);
  }
  const preflight = await f.preflight();
  assert.deepEqual(preflight.approval, f.approval);
  assert.equal(preflight.stage, "member-python-bootstrap");
  assert.equal(preflight.qualified, false);
  assert.deepEqual(preflight.runtimeBinding.request, request);
  assert.equal(preflight.runtimeBinding.requestBase64, f.requestBytes.toString("base64"));
  assert.deepEqual(preflight.runtimeBinding.approval, f.approval);
  assert.equal(preflight.runtimeBinding.registration.resourceGroup, f.prepared.resourceGroup);
  const verifier = path.join(__dirname, "../infra/certops-adcs/store-acme-receiver-recipient.cjs");
  const verify = recipient => execFileSync(process.execPath, [verifier, "--verify-readback"], { encoding: "utf8",
    input: JSON.stringify({ recipient, binding: preflight.runtimeBinding }), stdio: ["pipe", "pipe", "pipe"] }).trim();
  assert.equal(verify(f.originalRecipient), "ACME_RECIPIENT_READBACK_VERIFIED");
  assert.throws(() => verify({ ...f.originalRecipient, identityAclSha256: undefined }), /binding refused/);
  await assert.rejects(f.preflight({ env: { GITHUB_RUN_ATTEMPT: "2" } }));
  await assert.rejects(f.preflight({ env: { STORE_COLLECTOR_REVIEW: "other scope" } }), /cannot authorize ACME/);
  await assert.rejects(f.preflight({ run: { display_title: "Store receiver / calibration " + f.requestSha256 } }));
  await assert.rejects(f.preflight({ prepared: { memberVmId: "11111111-1111-4111-8111-111111111111" } }), /original preparation/);
});

function retentionAdmissionFixture(f) {
  const request = readAcmeStoreReceiverRequest(f.requestBytes, f.requestSha256, f.prepared, now);
  const nonce = "9".repeat(64), origin = "https://10.64.0.6:3444";
  const common = { scope: "certops-acme-retention-peer-readback-v1", nonce, observedUnixMs: now, requestSha256: f.requestSha256 };
  const group = f.memberResourceId.slice(0, f.memberResourceId.lastIndexOf("/"));
  const signerDer = Buffer.from("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex");
  const signerPublicKey = "-----BEGIN PUBLIC KEY-----\n" + signerDer.toString("base64") + "\n-----END PUBLIC KEY-----\n";
  const controller = { ...common, resourceId: group + "/control-plane", vmId: request.retention.controllerVmId,
    origin, serverLeafSha256: "1".repeat(64), signerSpkiSha256: hash(signerDer), signerPublicKey };
  const member = { ...common, resourceId: f.memberResourceId, vmId: f.prepared.memberVmId, relayLeafSha256: "3".repeat(64) };
  const preflight = { approval: f.approval, workflowCommit: f.receiver.workflowCommit,
    prepared: f.prepared, requestBase64: f.requestBytes.toString("base64"),
    registration: { subscriptionSha256: hash(f.subscriptionId), resourceGroup: f.prepared.resourceGroup,
      runId: f.prepared.prepareRunId, runAttempt: f.prepared.prepareAttempt, expiresAt: f.expiry,
      mediaReceiptSha256: f.prepared.custodyDigest, createdAt: new Date(now - 3600000).toISOString() } };
  return { preflight, subscriptionId: f.subscriptionId, controller, member, nonce, expectedOrigin: origin, now };
}

test("ACME retention authority follows the exact protected request and fresh ARM peer pins", () => {
  const f = continuationFixture();
  const inputs = retentionAdmissionFixture(f);
  const { controller, member, preflight } = inputs;
  const request = JSON.parse(f.requestBytes);
  const verified = verifyAcmeRetentionAdmission(inputs);
  assert.equal(verified.binding.controllerVmId, controller.vmId);
  assert.equal(verified.signerSpkiSha256, controller.signerSpkiSha256);
  assert.throws(() => verifyAcmeRetentionAdmission({ ...inputs, controller: { ...controller, signerSpkiSha256: "0".repeat(64) } }),
    /signing key differs from its ARM pin/);
  assert.throws(() => verifyAcmeRetentionAdmission({ ...inputs, member: { ...member, nonce: "0".repeat(64) } }), /challenge differs/);
  assert.throws(() => verifyAcmeRetentionAdmission({ ...inputs, controller: { ...controller, vmId: member.vmId } }), /controller VM readback differs/);
  assert.throws(() => verifyAcmeRetentionAdmission({ ...inputs, controller: { ...controller, requestSha256: "0".repeat(64) } }),
    /request differs/);
  const { retention, ...withoutScope } = request;
  const olderBytes = Buffer.from(JSON.stringify(withoutScope));
  const olderPreflight = { ...preflight, requestBase64: olderBytes.toString("base64"),
    approval: { ...preflight.approval, manifestSha256: hash(olderBytes) } };
  assert.throws(() => verifyAcmeRetentionAdmission({ ...inputs, preflight: olderPreflight }), /does not authorize retention-only/);
});

test("protected ACME member preflight rejects self-signed reviewer roles without an independent pin", async t => {
  const fixture = continuationFixture();
  const admission = retentionAdmissionFixture(fixture);
  const { handoff, handoffSha256 } = await fixture.act();
  const { binding: acmeBinding, signerSpkiSha256 } = verifyAcmeRetentionAdmission(admission);
  const processBinding = { archiveSha256: acmeBinding.archiveSha256, preparationSha256: acmeBinding.preparationSha256,
    expiresUnixMs: acmeBinding.expiresUnixMs, collectorSha256: hash("collector"),
    captureId: "1".repeat(32), observationRunId: "2".repeat(32) };
  const reviewer = generateKeyPairSync("ed25519"), etw = generateKeyPairSync("ed25519");
  const pem = key => key.export({ type: "spki", format: "pem" });
  const pin = key => hash(key.export({ type: "spki", format: "der" }));
  const scenario = { phase: "after-save-upload-lost", faultMode: "committed-ack-loss" };
  function role(sourceLifetimeId, restartQuiescence, signer = reviewer) {
    const receipt = Buffer.from(JSON.stringify({
      scope: restartQuiescence ? "certops-acme-store-restart-quiescence-v1" : "certops-acme-store-original-interruption-v1",
      acmeBinding, processBinding, ...scenario, source: "security", sourceLifetimeId,
      etwSpkiSha256: pin(etw.publicKey), drainageSpkiSha256: signerSpkiSha256,
    }));
    return { sourceLifetimeId, etwPublicKey: pem(etw.publicKey), review: {
      receiptBase64: receipt.toString("base64"), signatureBase64: sign(null, receipt, signer.privateKey).toString("base64"),
    } };
  }
  const input = { handoffBytes: handoff, handoffSha256, admission, scenario, processBinding,
    reviewerPublicKey: pem(reviewer.publicKey), reviewerSpkiSha256: pin(reviewer.publicKey),
    original: role("3".repeat(32), false), restart: role("4".repeat(32), true),
    signal: new AbortController().signal, now };
  assert.throws(() => preflightProtectedAcmeMember(input), /independently approved reviewer pin/);
  const attacker = generateKeyPairSync("ed25519");
  assert.throws(() => preflightProtectedAcmeMember({ ...input,
    reviewerPublicKey: pem(attacker.publicKey), reviewerSpkiSha256: pin(attacker.publicKey),
    original: role("3".repeat(32), false, attacker), restart: role("4".repeat(32), true, attacker),
  }), /independently approved reviewer pin/);
  if (process.platform === "win32") {
    t.mock.method(Date, "now", () => now);
    const stager = t.mock.method(require("../infra/certops-adcs/store-acme-staged-pebble.cjs"),
      "withAcmeStagedMemberPebble", async () => assert.fail("Unanchored role reached the stager"));
    const measure = t.mock.method(require("./certops-adcs-store-media-preflight"), "measureRegularFile",
      () => ({ bytes: handoff }));
    const runDirectory = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-" + "a".repeat(32);
    let opened = false;
    await assert.rejects(runStagedAcmeProtectedReadiness({ runDirectory, handoffPath: path.join(runDirectory, "handoff.json"),
      handoffSha256, admission, scenario, signal: input.signal,
      memberReview: { processBinding, reviewerPublicKey: pem(attacker.publicKey), reviewerSpkiSha256: pin(attacker.publicKey),
        original: role("3".repeat(32), false, attacker), restart: role("4".repeat(32), true, attacker) },
      openOriginalPhase() { opened = true; },
    }), /termination and isolation are not proven/);
    assert.equal(measure.mock.callCount(), 0);
    assert.equal(stager.mock.callCount(), 0);
    assert.equal(opened, false);
  }
  const liveRole = role => ({ review: role.review, reviewerPublicKey: input.reviewerPublicKey,
    reviewerSpkiSha256: input.reviewerSpkiSha256, etwPublicKey: role.etwPublicKey,
    securityReader: { lifetimeId: role.sourceLifetimeId } });
  const phase = { roles: { ...liveRole(input.original), processBinding }, restartWitness: liveRole(input.restart) };
  verifyProtectedAcmeMemberRoles(input, phase);
  assert.throws(() => verifyProtectedAcmeMemberRoles(input, { ...phase, restartWitness: undefined }), /native interruption role/);
  assert.throws(() => verifyProtectedAcmeMemberRoles(input, { ...phase, restartWitness: {
    ...phase.restartWitness, securityReader: { lifetimeId: input.original.sourceLifetimeId },
  } }));
  assert.throws(() => verifyProtectedAcmeMemberRoles(input, { ...phase, roles: {
    ...phase.roles, processBinding: { ...processBinding, captureId: "7".repeat(32) },
  } }), /process binding differs/);
  assert.throws(() => preflightProtectedAcmeMember({ ...input, handoffSha256: "0".repeat(64) }));
  assert.throws(() => preflightProtectedAcmeMember({ ...input, scenario: { ...scenario, faultMode: "invalid" } }),
    /Unknown protected ACME result fault mode/);
  assert.throws(() => preflightProtectedAcmeMember({ ...input, now: acmeBinding.expiresUnixMs }));
  const abort = new AbortController();
  abort.abort(new Error("withdrawn lease"));
  assert.throws(() => preflightProtectedAcmeMember({ ...input, signal: abort.signal }), /withdrawn lease/);
});

test("the ACME interruption arms the original Security reader before startup and withdraws the live action", async t => {
  if (process.platform !== "win32" || process.arch !== "x64") {
    assert.throws(() => createAcmeOriginalInterruption({}), /Original disposable Windows member required/);
    return;
  }
  const flag = "CERTOPS_WINDOWS_DISPOSABLE_HOST";
  const previous = process.env[flag];
  process.env[flag] = "1";
  t.after(() => { if (previous === undefined) delete process.env[flag]; else process.env[flag] = previous; });
  t.mock.method(Date, "now", () => now);
  const admission = retentionAdmissionFixture(continuationFixture());
  const { binding: acmeBinding, signerPublicKey, signerSpkiSha256 } = verifyAcmeRetentionAdmission(admission);
  const { archiveSha256, preparationSha256, expiresUnixMs } = acmeBinding;
  const processBinding = { archiveSha256, preparationSha256, expiresUnixMs, collectorSha256: hash("collector"),
    captureId: "1".repeat(32), observationRunId: "2".repeat(32) };
  const reviewer = generateKeyPairSync("ed25519"), etw = generateKeyPairSync("ed25519");
  const pem = key => key.export({ type: "spki", format: "pem" });
  const pin = key => hash(key.export({ type: "spki", format: "der" }));
  const phase = "after-finalization-before-save", sourceLifetimeId = "3".repeat(32);
  const receipt = Buffer.from(JSON.stringify({ scope: "certops-acme-store-original-interruption-v1",
    acmeBinding, processBinding, phase, source: "security", sourceLifetimeId, etwSpkiSha256: pin(etw.publicKey),
    drainageSpkiSha256: signerSpkiSha256 }));
  const security = new AbortController(), lifetime = new AbortController(), calls = [];
  const service = { name: "TokenTimerAgent", account: "LocalSystem" };
  const options = {
    retentionAdmission: admission, processBinding, phase, service, signal: lifetime.signal,
    review: { receiptBase64: receipt.toString("base64"), signatureBase64: sign(null, receipt, reviewer.privateKey).toString("base64") },
    reviewerPublicKey: pem(reviewer.publicKey), reviewerSpkiSha256: pin(reviewer.publicKey), etwPublicKey: pem(etw.publicKey),
    retention: { signal: lifetime.signal, native: { publicKey: createPublicKey(signerPublicKey) } },
    media: { signal: lifetime.signal, ready: Promise.resolve(), bind() { assert.fail("Media bound after Security withdrawal"); } },
    etwActor: { processTrace: { signal: lifetime.signal, ready: Promise.resolve({}) },
      async bindLossReader() { calls.push("security"); } },
    securityReader: { lifetimeId: sourceLifetimeId, signal: security.signal, ready: Promise.resolve(), identity: {} },
    scm: { async readService() {
      calls.push("scm");
      return { ...service, state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
    }, async restoreAfterFailure({ signal, originalHost }) {
      calls.push("restore");
      assert.equal(signal.aborted, false, "Cleanup must not use the withdrawn action signal");
      assert.equal(originalHost, undefined, "No original pair was admitted");
    } },
  };
  assert.throws(() => createAcmeOriginalInterruption({ ...options,
    retention: { signal: lifetime.signal, native: { publicKey: etw.publicKey } } }), /admitted controller key/);
  const pilot = createAcmeOriginalInterruption(options);
  const withdrawn = new Error("original Security source withdrew");
  const actions = { async startOriginalService(signal) {
    calls.push("start");
    security.abort(withdrawn);
    assert.equal(signal.reason, withdrawn);
  }, readRefusal() { assert.fail("Refusal read after Security withdrawal"); } };
  await assert.rejects(pilot.run(actions), error => error === withdrawn);
  assert.deepEqual(calls, ["security", "scm", "start", "restore", "scm"]);
  assert.equal(lifetime.signal.aborted, false);
  await assert.rejects(pilot.run(actions), /single-use/);

  const restoreFailure = new Error("owned SCM cleanup refused");
  const withoutCleanup = createAcmeOriginalInterruption({ ...options,
    securityReader: { ...options.securityReader, signal: new AbortController().signal },
    scm: { ...options.scm, async restoreAfterFailure() { throw restoreFailure; } },
  });
  await assert.rejects(withoutCleanup.run({ ...actions, async startOriginalService() { throw withdrawn; } }),
    error => error instanceof AggregateError && error.errors[0] === withdrawn && error.errors[1] === restoreFailure);

  const host = { pid: 51, createdFileTime: "01dc000000000001", image: "C:\\agent.exe", sid: "S-1-5-18" };
  const worker = { pid: 52, createdFileTime: "01dc000000000002", image: "C:\\node.exe", sid: "S-1-5-18" };
  const acquisitionSecurity = new AbortController();
  const releaseFailure = new Error("checkpoint release failed");
  let running = false, restored = false, checkpointReleased = false;
  const duringAcquisition = createAcmeOriginalInterruption({ ...options,
    securityReader: { ...options.securityReader, signal: acquisitionSecurity.signal },
    media: { signal: lifetime.signal, ready: Promise.resolve(), async bind() {
      return { archiveSha256, observationRunId: processBinding.observationRunId, hostPid: host.pid,
        hostCreatedFileTime: host.createdFileTime, workerPid: worker.pid, workerCreatedFileTime: worker.createdFileTime };
    } },
    scm: { async readService() { return { ...service, ...(running ?
      { state: "Running", startType: "Manual", pid: host.pid, createdFileTime: host.createdFileTime } :
      { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null }) }; },
    async restoreAfterFailure({ originalHost }) {
      assert.deepEqual(originalHost, { pid: host.pid, createdFileTime: host.createdFileTime });
      assert.equal(checkpointReleased, true, "SCM cleanup must wait for checkpoint cleanup");
      running = false;
      restored = true;
    } },
  });
  await assert.rejects(duringAcquisition.run({
    async startOriginalService() {
      running = true;
      return { scope: "acme-store-signed-installed-readback", memberVmId: acmeBinding.memberVmId, archiveSha256,
        service: { hostLifetime: host, workerLifetime: worker } };
    },
    async readRefusal() { return { transport: {}, async readHeldCheckpoint(signal) {
      acquisitionSecurity.abort(withdrawn);
      assert.equal(signal.reason, withdrawn);
      await new Promise(resolve => setTimeout(resolve, 10));
      checkpointReleased = true;
      throw new AggregateError([signal.reason, releaseFailure], "checkpoint cleanup failed");
    } }; },
  }), error => error instanceof AggregateError && error.errors[0] === withdrawn &&
    error.errors[1] instanceof AggregateError && error.errors[1].errors.includes(releaseFailure));
  assert.equal(restored, true);

  const delayedSecurity = new AbortController();
  const delayed = Promise.withResolvers(), readStarted = Promise.withResolvers(), deadline = new AbortController();
  let readFinished = false, restoredBeforeRead = false;
  running = false;
  const delayedRefusal = createAcmeOriginalInterruption({ ...options,
    securityReader: { ...options.securityReader, signal: delayedSecurity.signal },
    media: { signal: lifetime.signal, ready: Promise.resolve(), async bind() {
      return { archiveSha256, observationRunId: processBinding.observationRunId, hostPid: host.pid,
        hostCreatedFileTime: host.createdFileTime, workerPid: worker.pid, workerCreatedFileTime: worker.createdFileTime };
    } },
    scm: { async readService() { return { ...service, ...(running ?
      { state: "Running", startType: "Manual", pid: host.pid, createdFileTime: host.createdFileTime } :
      { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null }) }; },
    async restoreAfterFailure() { restoredBeforeRead = !readFinished; running = false; } },
  });
  const originalTimeout = AbortSignal.timeout.bind(AbortSignal);
  let usedDeadline = false;
  t.mock.method(AbortSignal, "timeout", ms => {
    if (ms === 30000 && !usedDeadline) { usedDeadline = true; return deadline.signal; }
    return originalTimeout(ms);
  });
  const result = delayedRefusal.run({
    async startOriginalService() {
      running = true;
      return { scope: "acme-store-signed-installed-readback", memberVmId: acmeBinding.memberVmId, archiveSha256,
        service: { hostLifetime: host, workerLifetime: worker } };
    },
    async readRefusal() {
      return { transport: {}, async readHeldCheckpoint(signal) {
        delayedSecurity.abort(withdrawn);
        assert.equal(signal.reason, withdrawn);
        readStarted.resolve();
        await delayed.promise;
        readFinished = true;
      } };
    },
  });
  await readStarted.promise;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(usedDeadline, true);
  deadline.abort(new Error("simulated cleanup deadline"));
  await assert.rejects(result, /ACME checkpoint withdrawal and cleanup failed/);
  assert.equal(restoredBeforeRead, true);
  delayed.resolve();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(readFinished, true);
});

test("the ACME campaign prepares only the protected receiver inputs and binds the exact request digest", () => {
  const f = continuationFixture();
  const configuration = { requestBytes: f.requestBytes, custodyBytes: f.custodyBytes, prepared: f.prepared,
    reviewedWorkflowSha: f.receiver.workflowCommit, prepareWorkflowSha: "a".repeat(40),
    registrationArtifactId: "21", preparationArtifactId: "22", now };
  const dispatch = prepareAcmeReceiverDispatch(configuration);
  assert.equal(dispatch.workflow, "certops-adcs-store-private-receiver.yml");
  assert.equal(dispatch.ref, "main");
  assert.equal(dispatch.inputs.calibration_manifest_sha256, f.requestSha256);
  assert.equal(dispatch.inputs.prepare_attempt, "1");
  assert.deepEqual(JSON.parse(dispatch.inputs.calibration_transfer_bundle.slice("acme-store:".length)), {
    requestBase64: f.requestBytes.toString("base64"), custodyReceiptBase64: f.custodyBytes.toString("base64"),
  });
  assert.throws(() => prepareAcmeReceiverDispatch({ ...configuration, now: Date.parse(f.expiry) }));
  assert.throws(() => prepareAcmeReceiverDispatch({ ...configuration, registrationArtifactId: "22" }));
});

test("held ACME staging joins the original handoff and private retention to one lease and inventory", async () => {
  const f = continuationFixture();
  const admission = retentionAdmissionFixture(f);
  const { handoff, handoffSha256 } = await f.act();
  const input = { handoffBytes: handoff, handoffSha256, admission, now };
  const joined = readAcmeStagedPebblePlan(input);
  const { plan, binding } = joined;
  const proof = {
    scope: "acme-store-member-staged-readback-v1", memberVmId: binding.memberVmId,
    preparationSha256: binding.preparationSha256, receiverRunId: binding.receiverRunId, receiverAttempt: binding.receiverAttempt,
    manifestSha256: f.originalRecipient.manifestSha256, ciphertextSha256: plan.ciphertextSha256,
    toolsReceiptSha256: plan.entries["pebble-build-receipt.json"], packageSha256: binding.archiveSha256,
    launcherSha256: plan.entries["tokentimer-agent-launcher.exe"], publisherLeafSha256: "f".repeat(64), qualificationPassed: false,
  };
  verifyHeldAcmeStagedReadback(proof, joined);
  const installed = { scope: "acme-store-signed-installed-readback", packageSha256: proof.packageSha256,
    launcherSha256: proof.launcherSha256, publisherLeafSha256: proof.publisherLeafSha256 };
  assert.deepEqual(bindHeldAcmeInstalledReadback(installed, proof),
    { ...installed, memberVmId: binding.memberVmId, archiveSha256: binding.archiveSha256 });
  for (const pin of ["packageSha256", "launcherSha256", "publisherLeafSha256"]) {
    assert.throws(() => bindHeldAcmeInstalledReadback({ ...installed, [pin]: hash(pin) }, proof), /differs from held/);
  }
  for (const change of [
    { memberVmId: binding.controllerVmId }, { receiverRunId: "901" }, { receiverAttempt: "2" },
    { ciphertextSha256: "1".repeat(64) }, { toolsReceiptSha256: "1".repeat(64) }, { packageSha256: "1".repeat(64) },
    { launcherSha256: "1".repeat(64) }, { qualificationPassed: true },
  ]) assert.throws(() => verifyHeldAcmeStagedReadback({ ...proof, ...change }, joined), /readback differs/);
  assert.throws(() => readAcmeStagedPebblePlan({ ...input, now: Date.parse(f.expiry) }), /lease expired/);
  assert.throws(() => readAcmeStagedPebblePlan({ ...input, handoffSha256: "1".repeat(64) }), /handoff changed/);
  const data = JSON.parse(handoff);
  data.memberResourceId = data.memberResourceId.replace("tt-certops-123-1", "tt-certops-124-1");
  const foreign = Buffer.from(JSON.stringify(data));
  assert.throws(() => readAcmeStagedPebblePlan({ ...input, handoffBytes: foreign, handoffSha256: hash(foreign) }),
    /another Windows member/);
  const foreignPublisher = Buffer.from(JSON.stringify({ ...JSON.parse(handoff), publisherProfileEku: "1.3.6.1.4.1.311.97.999.999.999" }));
  assert.throws(() => readAcmeStagedPebblePlan({ ...input, handoffBytes: foreignPublisher, handoffSha256: hash(foreignPublisher) }),
    /another publisher profile/);
  const wrongRun = { ...admission, preflight: { ...admission.preflight,
    approval: { ...admission.preflight.approval, runId: "901" } } };
  assert.throws(() => readAcmeStagedPebblePlan({ ...input, admission: wrongRun }), /another receiver or lease/);
});

test("prepared ACME native argv joins the exact HTTPS controller, worker and observation run", () => {
  const root = "C:\\Program Files\\TokenTimerAgent\\app";
  const expected = { host: root + "\\bin\\tokentimer-agent-host-amd64.exe", node: root + "\\runtime\\amd64\\node.exe",
    entry: root + "\\bin\\tokentimer-agent.js", config: "C:\\state" };
  const { host, node, entry, config } = expected;
  const prepared = { preparedOrigin: "https://10.64.0.6", observationRunId: "a".repeat(32) };
  const command = `"${host}" --prepared-server-url "${prepared.preparedOrigin}" "${node}" --use-system-ca "${entry}"`;
  assert.doesNotThrow(() => verifyPreparedAcmeStoreCommand(command, root, prepared.preparedOrigin));
  assert.doesNotThrow(() => verifyPreparedAcmeStoreCommand(command.replace("--use-system-ca ", ""), root, prepared.preparedOrigin));
  assert.throws(() => verifyPreparedAcmeStoreCommand(command, root, "https://127.0.0.1"), /held SCM command differs/);
  assert.throws(() => verifyPreparedAcmeStoreCommand(command.replace("--use-system-ca", "--require=other.js"), root,
    prepared.preparedOrigin), /Unreviewed/);
  const serviceArgs = [host, "--prepared-server-url", prepared.preparedOrigin, node, "--use-system-ca", entry];
  const native = { serviceArgs, hostExe: host, childExe: node, childArgs: [node, "--use-system-ca", entry],
    hostId: 100, childId: 101, parentId: 100, hostCreation: "earlier", childCreation: "later", hostSid: "S-1-5-18", childSid: "S-1-5-18",
    environment: [`TOKENTIMER_AGENT_CONFIG_DIR=${config}`, `TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=${prepared.observationRunId}`] };
  assert.equal(validatePreparedAcmeStoreObservation(native, expected, prepared), true);
  for (const [change, failure] of [
    [{ serviceArgs: [host, node, entry] }, /prepared controller/],
    [{ serviceArgs: serviceArgs.with(2, "https://127.0.0.1") }, /prepared controller/],
    [{ serviceArgs: serviceArgs.with(4, "--require=other.js") }, /Unreviewed/],
    [{ childArgs: native.childArgs.with(1, "--use-bundled-ca") }, /flags differ/],
    [{ environment: [...native.environment, `TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=${"b".repeat(32)}`] }, /run changed/],
    [{ parentId: 102 }, /100/],
  ]) assert.throws(() => validatePreparedAcmeStoreObservation({ ...native, ...change }, expected, prepared), failure);
  assert.throws(() => validatePreparedAcmeStoreObservation(native, expected, { ...prepared, preparedOrigin: "http://127.0.0.1:81" }),
    /prepared HTTPS controller/);
});

test("ACME retention reads both stock ARM peers on one challenge and stops on a refused role", { skip: process.platform !== "win32" }, () => {
  const f = continuationFixture();
  const timestamp = Date.now();
  const expiresAt = new Date(timestamp + 3600000).toISOString();
  const request = JSON.parse(f.requestBytes);
  request.member.expiresAt = expiresAt;
  const bytes = Buffer.from(JSON.stringify(request));
  const approval = { ...f.approval, manifestSha256: hash(bytes) };
  const registeredAt = new Date(timestamp - 3600000).toISOString();
  const binding = { request, requestBase64: bytes.toString("base64"), approval, workflowCommit: f.receiver.workflowCommit,
    prepared: { ...f.prepared, expiresAt },
    registration: { subscriptionSha256: hash(f.subscriptionId), resourceGroup: f.prepared.resourceGroup,
      runId: f.prepared.prepareRunId, runAttempt: f.prepared.prepareAttempt, workflowCommit: f.receiver.workflowCommit,
      expiresAt, createdAt: registeredAt, mediaReceiptSha256: f.prepared.custodyDigest } };
  const common = { scope: "certops-acme-retention-peer-readback-v1", observedUnixMs: timestamp, requestSha256: approval.manifestSha256 };
  const signer = Buffer.from("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex");
  const signerPublicKey = "-----BEGIN PUBLIC KEY-----\n" + signer.toString("base64") + "\n-----END PUBLIC KEY-----\n";
  const prefix = f.memberResourceId.slice(0, f.memberResourceId.lastIndexOf("/"));
  const controller = { ...common, resourceId: prefix + "/control-plane", vmId: request.retention.controllerVmId,
    origin: "https://10.64.0.6:3444", serverLeafSha256: "1".repeat(64), signerSpkiSha256: hash(signer), signerPublicKey };
  const member = { ...common, resourceId: f.memberResourceId, vmId: f.prepared.memberVmId, relayLeafSha256: "3".repeat(64) };
  for (const scenario of ["pass", "pass-linux", "stale", "denied"]) {
    const result = execFileSync("pwsh", ["-NoLogo", "-NoProfile", "-NonInteractive", "-File",
      path.join(__dirname, "certops-acme-retention-arm-readback.test.ps1")], {
      input: JSON.stringify({ binding, member, controller, subscriptionId: f.subscriptionId, scenario }), encoding: "utf8", timeout: 15000 });
    assert.equal(result.trim(), "ACME_RETENTION_ARM_PEER_TEST_PASSED");
  }
});

test("ACME bootstrap projection only exposes allowlisted public fingerprints from the original bytes", () => {
  const f = continuationFixture();
  const raw = Buffer.from(JSON.stringify(f.bootstrap));
  const reviewed = { approval: f.approval, receiver: f.receiver, now,
    request: readAcmeStoreReceiverRequest(f.requestBytes, f.requestSha256, f.prepared, now) };
  const base = { scope: "acme-store-member-bootstrap-public-v1", verdict: "bootstrap-readback-verified",
    bootstrapSha256: hash(raw), recipientSha256: f.originalRecipient.recipientSha256 };
  assert.deepEqual(projectAcmeStoreBootstrap(raw, reviewed), base);
  const knownPublicRun = { runId: f.approval.runId, attempt: f.approval.attempt };
  const projection = projectAcmeStoreBootstrap(raw, reviewed, knownPublicRun);
  assert.deepEqual(projection, { ...base, receiverRunId: knownPublicRun.runId, receiverAttempt: knownPublicRun.attempt });
  verifyAcmeStoreBootstrapProjection(projection, raw, reviewed, knownPublicRun);
  const wire = JSON.stringify(projection);
  for (const privateValue of [f.runDirectory, f.memberResourceId, f.prepared.memberVmId, f.requestSha256,
    f.originalRecipient.recipientRecordSha256, f.originalRecipient.publicRecipient, f.originalRecipient.roleAclSha256,
    f.originalRecipient.identityAclSha256, f.runtime.python.path, f.runtime.python.executableSha256]) {
    assert.equal(wire.includes(JSON.stringify(privateValue)), false);
  }
  for (const extra of [
    { sid: "S-1-5-18" }, { pki: "private CA or certificate" }, { acl: "private DACL" },
    { privateId: f.prepared.memberVmId }, { path: f.runDirectory }, { proofBytes: raw.toString("base64") },
    { ageRecipient: f.originalRecipient.publicRecipient },
  ]) assert.throws(() => verifyAcmeStoreBootstrapProjection({ ...projection, ...extra }, raw, reviewed, knownPublicRun), /privately retained/);
  const changedBytes = Buffer.concat([raw, Buffer.from("\n")]);
  assert.throws(() => verifyAcmeStoreBootstrapProjection(projection, changedBytes, reviewed, knownPublicRun), /privately retained/);
  assert.throws(() => projectAcmeStoreBootstrap(raw, reviewed, { ...knownPublicRun, attempt: "2" }));
  const withoutPossession = Buffer.from(JSON.stringify({ ...f.bootstrap, recipient: { ...f.originalRecipient, possessionVerified: false } }));
  assert.throws(() => projectAcmeStoreBootstrap(withoutPossession, reviewed, knownPublicRun), /AGE possession/);
});

test("ACME reopens only the matching original bootstrap with fresh stock custody signatures", async () => {
  const fixture = continuationFixture();
  const bytes = Buffer.from(JSON.stringify(fixture.bootstrap));
  const request = readAcmeStoreReceiverRequest(fixture.requestBytes, fixture.requestSha256, fixture.prepared, now);
  const reviewed = { request, approval: fixture.approval, receiver: fixture.receiver, subscriptionId: fixture.subscriptionId, now };
  const knownPublicRun = { runId: fixture.approval.runId, attempt: fixture.approval.attempt };
  const projection = projectAcmeStoreBootstrap(bytes, reviewed, knownPublicRun);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const storeId = hash(publicKey.export({ type: "spki", format: "der" }));
  const retentionBinding = acmeRetentionBinding(fixture, request);
  const contentSha256 = projection.bootstrapSha256;
  const receiptId = hash(JSON.stringify({ stream: "native", binding: retentionBinding, storeId, contentSha256 }));
  const originalFlush = { receiptId, contentSha256, storeId, flushCompleted: true };
  const signal = new AbortController().signal;
  const observedNonces = new Set();
  const reader = (replyBytes = bytes, useFreshNonce = true) => ({
    publicKey,
    async readBack({ receiptId: observed, nonce, maxBytes, signal: active }) {
      assert.equal(observed, receiptId);
      assert.match(nonce, /^[a-f0-9]{64}$/);
      assert.ok(!observedNonces.has(nonce));
      observedNonces.add(nonce);
      assert.equal(maxBytes, 16384);
      active.throwIfAborted();
      const signed = { receiptId, storeId, nonce: useFreshNonce ? nonce : "c".repeat(64), contentSha256: hash(replyBytes) };
      return { bytes: replyBytes, signature: sign(null, Buffer.from(JSON.stringify(signed)), privateKey) };
    },
  });
  const input = { projection, reviewed, knownPublicRun, retentionBinding, originalFlush, approvedSignerSha256: storeId,
    native: reader(), signal, clock: () => now };
  await verifyAcmeStoreBootstrapPrivateReadback(input);
  await verifyAcmeStoreBootstrapPrivateReadback(input);
  assert.equal(observedNonces.size, 2);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input, approvedSignerSha256: "0".repeat(64) }), /approved pin/);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input,
    projection: { ...projection, privateDirectory: fixture.runDirectory } }), /allowlisted public/);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input, originalFlush: undefined }), /retention receipt differs/);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input, native: undefined }), /private reader required/);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input,
    retentionBinding: { ...retentionBinding, preparationSha256: "0".repeat(64) } }), /another preparation/);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input,
    retentionBinding: { ...retentionBinding, archiveSha256: "0".repeat(64) } }), /another archive/);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input, clock: () => Date.parse(fixture.expiry) }), /lease expired/);
  assert.equal(observedNonces.size, 2);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input, native: reader(bytes, false) }), /signature differs/);
  const altered = Buffer.concat([bytes, Buffer.from("\n")]);
  await assert.rejects(verifyAcmeStoreBootstrapPrivateReadback({ ...input, native: reader(altered) }), /privately retained bootstrap/);
});

test("the completed protected ACME receiver emits exact bytes the member parser accepts", async () => {
  const f = continuationFixture();
  const proof = await f.act();
  const guest = readAcmeStoreMemberHandoff(proof.handoff, proof.handoffSha256, now);
  assert.equal(proof.qualificationPassed, false);
  assert.equal(proof.memberResourceId, f.memberResourceId);
  assert.equal(guest.plan.receiver.expiresAt, f.expiry);
  assert.equal(guest.plan.recipientRecordSha256, f.originalRecipient.recipientRecordSha256);
  assert.equal(proof.runtime.python.path, f.runtime.python.path);
  assert.equal(proof.runtime.python.sha256, f.runtime.python.executableSha256);
  assert.equal(proof.blobName, "store-calibration-" + guest.plan.ciphertextSha256 + ".age");
});

test("ACME proves its scoped stock custody before writing original ARM bootstrap bytes", async () => {
  const f = continuationFixture();
  const request = readAcmeStoreReceiverRequest(f.requestBytes, f.requestSha256, f.prepared, now);
  const reviewed = { approval: f.approval, receiver: f.receiver, request, subscriptionId: f.subscriptionId, now };
  const bootstrapBytes = Buffer.from(JSON.stringify(f.bootstrap));
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const storeId = hash(publicKey.export({ type: "spki", format: "der" }));
  const binding = acmeRetentionBinding(f, request);
  const signal = new AbortController().signal;
  function localStockPort({ staleNonce = false, replaceProbe = false } = {}) {
    const entries = new Map(), writes = [], reads = [];
    const stock = createStoreCalibrationRetentionRoutes({ binding, storage: { native: {
      async writeAndFlush({ bytes, contentSha256 }) {
        const receiptId = hash(JSON.stringify({ stream: "native", binding, storeId, contentSha256 }));
        assert.equal(entries.has(receiptId), false);
        writes.push(bytes);
        entries.set(receiptId, Buffer.from(bytes));
        return { receiptId, contentSha256, storeId, flushCompleted: true };
      },
      async readBack({ receiptId, nonce }) {
        reads.push({ receiptId, nonce });
        const bytes = replaceProbe ? Buffer.from("foreign probe") : entries.get(receiptId);
        const message = { receiptId, storeId, nonce: staleNonce ? "d".repeat(64) : nonce, contentSha256: hash(bytes) };
        return { bytes, signature: sign(null, Buffer.from(JSON.stringify(message)), privateKey) };
      },
    } }, key: publicKey, storeId });
    const { native } = openStoreCalibrationRetention({ binding, publicKey, key: publicKey, storeId,
      async post(route, body, host, active) {
        assert.equal(host, null);
        assert.ok(stock[route]);
        return (await stock[route](body, active)).reply;
      },
    });
    return { native, writes, reads };
  }
  const original = localStockPort();
  const args = { bootstrapBytes, reviewed, retentionBinding: binding, native: original.native, approvedSignerSha256: storeId,
    signal, clock: () => now };
  await assert.rejects(retainAcmeStoreOriginalBootstrap({ ...args, native: undefined }), /private reader required/);
  await assert.rejects(retainAcmeStoreOriginalBootstrap({ ...args,
    retentionBinding: { ...binding, preparationSha256: "0".repeat(64) } }), /another preparation/);
  await assert.rejects(retainAcmeStoreOriginalBootstrap({ ...args, approvedSignerSha256: "8".repeat(64) }), /approved pin/);
  assert.equal(original.writes.length, 0);

  for (const options of [{ staleNonce: true }, { replaceProbe: true }]) {
    const unproven = localStockPort(options);
    await assert.rejects(retainAcmeStoreOriginalBootstrap({ ...args, native: unproven.native }));
    assert.equal(unproven.writes.length, 1);
    assert.equal(JSON.parse(unproven.writes[0]).scope, "acme-store-bootstrap-custody-probe-v1");
  }
  const retained = await retainAcmeStoreOriginalBootstrap(args);
  assert.equal(original.writes.length, 2);
  assert.deepEqual(Object.keys(JSON.parse(original.writes[0])).sort(), ["nonce", "requestSha256", "scope"]);
  assert.deepEqual(original.writes[1], bootstrapBytes);
  assert.equal(retained.originalFlush.contentSha256, hash(bootstrapBytes));
  assert.deepEqual(retained.projection, projectAcmeStoreBootstrap(bootstrapBytes, reviewed));
  await verifyAcmeStoreBootstrapPrivateReadback({ ...args, ...retained });

  const filetime = ms => ((BigInt(ms) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");
  const startup = { ...args, manifestSha256: f.originalRecipient.manifestSha256,
    ca: { pid: 101, createdFileTime: filetime(now - 100), imageSha256: request.entries["pebble.exe"], image: "private local path" },
    challenge: { pid: 102, createdFileTime: filetime(now - 200), imageSha256: request.entries["pebble-challtestsrv.exe"] } };
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup, ca: { ...startup.ca, imageSha256: "0".repeat(64) } }),
    /startup image differs/);
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup, ca: startup.challenge }), /startup image differs/);
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup, ca: { ...startup.ca, pid: startup.challenge.pid } }),
    /two original processes/);
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup, ca: { ...startup.ca, createdFileTime: filetime(now + 1) } }),
    /creation is outside/);
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup,
    challenge: { ...startup.challenge, createdFileTime: filetime(binding.createdUnixMs - 1) } }), /creation is outside/);
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup,
    challenge: { ...startup.challenge, createdFileTime: filetime(now - 10) } }), /challenge process must start first/);
  const staleStartup = localStockPort({ staleNonce: true });
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup, native: staleStartup.native }), { code: "ERR_ASSERTION" });
  assert.equal(staleStartup.writes.length, 1);
  const changedStartup = localStockPort({ replaceProbe: true });
  await assert.rejects(retainAcmeStorePebbleStartup({ ...startup, native: changedStartup.native }),
    /startup changed during private readback/);
  assert.equal(changedStartup.writes.length, 1);
  assert.equal(original.writes.length, 2);
  const retainedStartup = await retainAcmeStorePebbleStartup(startup);
  const startupBytes = original.writes[2];
  const proof = JSON.parse(startupBytes);
  assert.equal(retainedStartup.contentSha256, hash(startupBytes));
  assert.equal(proof.manifestSha256, f.originalRecipient.manifestSha256);
  assert.equal(proof.qualificationPassed, false);
  assert.deepEqual(proof.identities["pebble.exe"], { pid: startup.ca.pid, createdFileTime: startup.ca.createdFileTime,
    imageSha256: startup.ca.imageSha256 });
  const read = { ...args, manifestSha256: startup.manifestSha256, startupReceipt: retainedStartup, runtimeStartedUnixMs: now - 300 };
  const writtenReadback = original.reads.at(-1);
  assert.deepEqual(await verifyAcmeStorePebbleStartupPrivateReadback(read), proof);
  assert.equal(original.reads.at(-1).receiptId, writtenReadback.receiptId);
  assert.notEqual(original.reads.at(-1).nonce, writtenReadback.nonce);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, runtimeStartedUnixMs: undefined }),
    /runtime start is required/);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, runtimeStartedUnixMs: now - 150 }),
    /creation is outside/);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, startupReceipt: undefined }));
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read,
    startupReceipt: { ...retainedStartup, contentSha256: "0".repeat(64) } }), /retention receipt differs/);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, manifestSha256: "0".repeat(64) }),
    /another scope, lease or inventory/);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read,
    clock: () => Date.parse(reviewed.receiver.expiresAt) }), /lease expired/);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, native: changedStartup.native }),
    /bytes differ from the original receipt/);
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, native: staleStartup.native }), { code: "ERR_ASSERTION" });
  const lost = AbortSignal.abort(new Error("original Pebble lifetime ended"));
  await assert.rejects(verifyAcmeStorePebbleStartupPrivateReadback({ ...read, signal: lost }), /original Pebble lifetime ended/);
});

test("ACME continuation refuses replay, alternate authority, changed AGE or runtime, and incomplete transport", async () => {
  const f = continuationFixture();
  const controller = new AbortController();
  controller.abort(new Error("original readback lost"));
  for (const [change, message] of [
    [{ run: { display_title: "Store receiver / calibration " + f.approval.manifestSha256 } }, undefined],
    [{ run: { run_attempt: 2 } }, undefined],
    [{ run: { status: "in_progress" } }, /has not finished/],
    [{ job: { conclusion: "failure" } }, /receiver job did not succeed/],
    [{ unverifiedCommit: true }, undefined],
    [{ receiver: { calibrationApproval: f.approval } }, /Calibration approval cannot admit ACME/],
    [{ missingPrivateRetention: true }, /private ACME retention proof required/],
    [{ includePrivateInZip: true }, /public projection and infrastructure receipt only/],
    [{ projectionText: JSON.stringify(f.bootstrap) }, /Bounded public ACME projection/],
    [{ projection: { hiddenPath: f.runDirectory } }, /allowlisted public ACME bootstrap projection/],
    [{ projectionText: '{"scope":"extra","scope":"visible"}' }, /projection encoding required/],
    [{ receiver: { bootstrap: f.bootstrap } }, /Unexpected ACME continuation record fields/],
    [{ receiverPrefix: '{"scope":"duplicate",' }, /infrastructure receipt encoding required/],
    [{ projection: { bootstrapSha256: "0".repeat(64) } }, /private ACME retention receipt differs/],
    [{ stalePrivateSignature: true }, undefined],
    [{ privateBytes: Buffer.from(JSON.stringify(f.bootstrap) + "\n") }, /privately retained bootstrap/],
    [{ privateRetention: { approvedSignerSha256: "8".repeat(64) } }, /approved pin/],
    [{ bootstrap: { recipient: { ...f.originalRecipient, possessionVerified: false } } }, /AGE possession/],
    [{ bootstrap: { recipient: { ...f.originalRecipient, ageSha256: "0".repeat(64) } } }, /AGE executable differs/],
    [{ bootstrap: { recipient: { ...f.originalRecipient, recipientSha256: "0".repeat(64) } } }, /recipient bytes differ/],
    [{ bootstrap: { recipient: { ...f.originalRecipient, manifestSha256: "0".repeat(64) } } }, /finalized ACME manifest differs/],
    [{ bootstrap: { recipient: { ...f.originalRecipient, roleAclSha256: undefined } } }, undefined],
    [{ bootstrap: { recipient: { ...f.originalRecipient, identityAclSha256: "unverified" } } }, undefined],
    [{ bootstrap: { recipient: { ...f.originalRecipient, keygenSha256: "0".repeat(64) } } }, undefined],
    [{ bootstrap: { runtime: { ...f.runtime, python: { ...f.runtime.python, executableSha256: "0".repeat(64) } } } }, /runtime executable differs/],
    [{ bootstrap: { runtime: { ...f.runtime, python: { ...f.runtime.python, path: "C:\\other\\python.exe" } } } }, undefined],
    [{ bootstrap: { runtime: { ...f.runtime, python: { ...f.runtime.python,
      path: path.win32.join(path.win32.dirname(path.win32.dirname(f.runtime.python.path)), "alternate", "python.exe") } } } },
    /protected CPython image path differs/],
    [{ seal: { receiverRun: "900/2" } }, undefined],
    [{ put: { planSha256: "0".repeat(64) } }, /exact protected handoff plan/],
    [{ absent: { sendPlanSha256: "7".repeat(64) } }, /different send plan/],
    [{ writer: { roleId: "33333333-3333-4333-8333-333333333333" } }, /writer role assignment scope differs/],
    [{ writer: { roleId: "/subscriptions/other/providers/Microsoft.Authorization/roleAssignments/33333333-3333-4333-8333-333333333333" } },
      /writer role assignment scope differs/],
    [{ absent: { roleId: "33333333-3333-4333-8333-333333333333" } }, /different scoped role assignment/],
    [{ absent: { absent: false } }, /temporary writer must be absent/],
    [{ absent: { utc: "2030-01-01T00:01:00Z" } }, /outside the original lease/],
    [{ expiredMedia: true }, /expired/],
    [{ signal: controller.signal }, /original readback lost/],
  ]) await assert.rejects(f.act(change), message);
});

test("crash recovery qualifies only from live reads taken before either observer stops", { timeout: 180000 }, async t => {
  if (process.platform !== "win32" || process.arch !== "x64") return;
  const staged = stagedFixture(t);
  const stagedProof = staged.verify();
  const { raw, opts } = staged.stagedInput();
  const packageSha256 = stagedProof.packageSha256;
  const request = JSON.parse(continuationFixture().requestBytes.toString());
  const archiveName = Object.keys(request.entries).find(name => name.endsWith(".tgz"));
  assert.ok(archiveName);
  request.entries[archiveName] = packageSha256;
  const requestBytes = Buffer.from(JSON.stringify(request));
  const aligned = continuationFixture();
  aligned.requestBytes = requestBytes;
  aligned.requestSha256 = hash(requestBytes);
  aligned.approval = { ...aligned.approval, manifestSha256: aligned.requestSha256 };
  t.mock.method(Date, "now", () => now);
  const admission = retentionAdmissionFixture(aligned);
  const { binding } = verifyAcmeRetentionAdmission(admission);
  assert.equal(binding.archiveSha256, packageSha256);
  const previousHost = process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST;
  process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST = "1";
  t.after(() => {
    if (previousHost === undefined) delete process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST;
    else process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST = previousHost;
  });
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "acme-crash-recovery-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const exe = path.join(work, "readback.exe");
  const stdoutPath = path.join(work, "stdout.json");
  const logPath = path.join(work, "reads.log");
  fs.writeFileSync(path.join(work, "readback.cs"), `
using System;
using System.IO;
class Readback {
  static void Main() {
    var bytes = File.ReadAllBytes(Environment.GetEnvironmentVariable("ACME_READBACK_STDOUT"));
    using (var stdout = Console.OpenStandardOutput()) stdout.Write(bytes, 0, bytes.Length);
    File.AppendAllText(Environment.GetEnvironmentVariable("ACME_READBACK_LOG"), "read\\n");
  }
}`);
  execFileSync(path.join(process.env.WINDIR, "Microsoft.NET", "Framework64", "v4.0.30319", "csc.exe"),
    ["/nologo", "/out:" + exe, path.join(work, "readback.cs")], { stdio: "pipe", timeout: 30000 });
  process.env.ACME_READBACK_STDOUT = stdoutPath;
  process.env.ACME_READBACK_LOG = logPath;
  t.after(() => { delete process.env.ACME_READBACK_STDOUT; delete process.env.ACME_READBACK_LOG; });
  const root = "C:\\TokenTimer\\qualification-agent";
  const configDir = root + "\\state";
  const hostImage = root + "\\bin\\tokentimer-agent-host-amd64.exe";
  const nodeImage = root + "\\runtime\\amd64\\node.exe";
  const entryImage = root + "\\bin\\tokentimer-agent.js";
  const profile = "1.3.6.1.4.1.311.97.111.222.333";
  const ft = ms => ((BigInt(ms) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");
  assert.match(ft(now - 50000), /^[0-7][a-f0-9]{15}$/);
  const leafPem = fs.readFileSync(path.join(__dirname, "../packages/agent/src/verify/fixtures/leaf.crt.pem"));
  const leaf = new X509Certificate(leafPem);
  const fingerprint = hash(leaf.raw);
  const spki = hash(leaf.publicKey.export({ type: "spki", format: "der" }));
  const seed = Buffer.from("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "hex");
  const drainageKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const signerDer = Buffer.from("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex");
  assert.ok(createPublicKey(drainageKey).export({ type: "spki", format: "der" }).equals(signerDer));
  const signerPem = "-----BEGIN PUBLIC KEY-----\n" + signerDer.toString("base64") + "\n-----END PUBLIC KEY-----\n";
  const drainageSpki = hash(signerDer);
  const reviewer = generateKeyPairSync("ed25519");
  const etwKey = generateKeyPairSync("ed25519");
  const pem = key => key.export({ type: "spki", format: "pem" });
  const pin = key => hash(key.export({ type: "spki", format: "der" }));
  assert.equal(new Set([pin(reviewer.publicKey), pin(etwKey.publicKey), drainageSpki]).size, 3);
  const ids = {
    job: "22222222-2222-4222-8222-222222222222", continuation: "33333333-3333-4333-8333-333333333333",
    claim: "44444444-4444-4444-8444-444444444444", continuationClaim: "55555555-5555-4555-8555-555555555555",
    enrollment: "66666666-6666-4666-8666-666666666666", receipt: "77777777-7777-4777-8777-777777777777",
  };
  const containerName = "tokentimer-enr-" + ids.enrollment;
  const requestSha256 = hash("frozen-acme-request");
  const children = [];
  t.after(() => { for (const child of children) if (child.exitCode === null) child.kill(); });
  function exitedChild() {
    const child = spawn(process.execPath, ["-e", "process.exit(0)"], { stdio: "ignore", windowsHide: true });
    children.push(child);
    const exited = new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code, signal) => resolve({ code, signal }));
    });
    return { child, exited };
  }
  function observation(sid) {
    const host = { pid: 51, image: hostImage, sid, createdFileTime: ft(now - 50000) };
    const worker = { pid: 52, image: nodeImage, sid, createdFileTime: ft(now - 40000) };
    return {
      launcher: { sha256: stagedProof.launcherSha256, publisherSha256: stagedProof.publisherLeafSha256, timestamp: "2030-01-01T00:00:00.000Z" },
      inventory: { InventorySha256: stagedProof.inventorySha256, ProfileEku: profile, Timestamp: "2030-01-01T00:00:00.000Z" },
      cmsLeaf: stagedProof.publisherLeafSha256,
      service: {
        serviceArgs: [hostImage, nodeImage, entryImage], hostExe: hostImage, childExe: nodeImage,
        childArgs: [nodeImage, entryImage],
        hostId: host.pid, childId: worker.pid, parentId: host.pid, hostCreation: "original-host", childCreation: "original-worker",
        hostSid: sid, childSid: sid, environment: ["TOKENTIMER_AGENT_CONFIG_DIR=" + configDir],
        hostLifetime: host, workerLifetime: worker,
      },
    };
  }
  function campaignFor(defect) {
    fs.writeFileSync(logPath, "");
    fs.writeFileSync(stdoutPath, JSON.stringify(observation(defect === "sid" ? "LocalSystem" : "S-1-5-18")));
    const holder = { interrupts: 0, trace: [], seen: [] };
    const records = new Map();
    const originalHost = { pid: 51, createdFileTime: ft(now - 50000), image: hostImage };
    const originalWorker = { pid: 52, createdFileTime: ft(now - 40000), image: nodeImage };
    const restartHost = { pid: 53, createdFileTime: ft(now - 10000), image: hostImage };
    const restartWorker = { pid: 54, createdFileTime: ft(now - 9000), image: nodeImage };
    return { holder, campaign: {
      archivePath: staged.archive, archiveSha256: packageSha256, custodyBytes: raw, custody: opts,
      windows: { publisherProfileEku: profile, installed: { root, config: configDir }, pwshPath: exe },
      async persistEvidence({ recordJson, sha256 }) {
        const receiptId = sha256.slice(0, 32);
        records.set(receiptId, recordJson);
        return { flushed: true, receiptId };
      },
      async readEvidence({ receiptId }) { return records.get(receiptId); },
      async openPhase(scenario) {
        holder.seen.push({ phase: scenario.phase, ...(scenario.faultMode && { faultMode: scenario.faultMode }) });
        const saved = scenario.phase === "after-save-upload-lost";
        const captureId = saved ? "b".repeat(32) : "a".repeat(32);
        const observationRunId = saved ? "d".repeat(32) : "c".repeat(32);
        const dnsName = createRunDnsName("lab.test");
        const coverageId = saved ? "e".repeat(32) : "f".repeat(32);
        const processBinding = {
          archiveSha256: binding.archiveSha256, preparationSha256: binding.preparationSha256, collectorSha256: hash("collector"),
          observationRunId, captureId, expiresUnixMs: binding.expiresUnixMs,
        };
        const sessions = {
          original: saved ? "12121212-1212-4121-8121-121212121212" : "12121212-1212-4121-8121-121212121211",
          restart: saved ? "13131313-1313-4131-8131-131313131313" : "13131313-1313-4131-8131-131313131312",
        };
        if (defect === "reuseSession") sessions.restart = sessions.original;
        const sourceIds = { original: saved ? "32".repeat(16) : "31".repeat(16), restart: saved ? "42".repeat(16) : "41".repeat(16) };
        function signRole(sourceLifetimeId, restartQuiescence, sessionGuid) {
          const body = Buffer.from(JSON.stringify({
            scope: restartQuiescence ? "certops-acme-store-restart-quiescence-v1" : "certops-acme-store-original-interruption-v1",
            acmeBinding: binding, processBinding, phase: scenario.phase, ...(scenario.faultMode && { faultMode: scenario.faultMode }),
            source: "security", sourceLifetimeId, etwSpkiSha256: pin(etwKey.publicKey), drainageSpkiSha256: drainageSpki,
          }));
          return { body, review: { receiptBase64: body.toString("base64"), signatureBase64: sign(null, body, reviewer.privateKey).toString("base64") } };
        }
        function witness({ restart, sessionGuid, sourceLifetimeId, host, worker, faultTime, lossTime, workerExit, hostExit }) {
          const security = new AbortController();
          const lifetime = new AbortController();
          const mediaSignal = new AbortController();
          const traceSignal = new AbortController();
          const anchor = { observationRunId, computer: "fixture", afterOrdinal: "0", sessionGuid };
          const role = signRole(sourceLifetimeId, restart, sessionGuid);
          const store = new Map();
          const storeId = drainageSpki;
          return {
            retentionAdmission: admission, processBinding, service, phase: scenario.phase, ...(scenario.faultMode && { faultMode: scenario.faultMode }),
            review: role.review, reviewerPublicKey: pem(reviewer.publicKey), reviewerSpkiSha256: pin(reviewer.publicKey),
            etwPublicKey: pem(etwKey.publicKey), signal: lifetime.signal,
            retention: { signal: new AbortController().signal, native: {
              publicKey: createPublicKey(signerPem),
              async writeAndFlush({ bytes, contentSha256 }) {
                assert.equal(hash(bytes), contentSha256);
                const receiptId = hash(Buffer.concat([Buffer.from(restart ? "restart" : "original"), bytes]));
                store.set(receiptId, Buffer.from(bytes));
                return { receiptId, contentSha256, storeId, flushCompleted: true };
              },
              async readBack({ receiptId, nonce }) {
                const bytes = store.get(receiptId);
                const contentSha256 = hash(bytes);
                const challenge = Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256 }));
                return { bytes, signature: sign(null, challenge, drainageKey) };
              },
            } },
            media: { signal: mediaSignal.signal, ready: Promise.resolve(), async bind() {
              return { archiveSha256: packageSha256, observationRunId, hostPid: host.pid, hostCreatedFileTime: host.createdFileTime,
                workerPid: worker.pid, workerCreatedFileTime: worker.createdFileTime };
            }, async readStopped() { return { hostExitFileTime: hostExit, workerExitFileTime: workerExit }; }, async release() {} },
            etwActor: { processTrace: { signal: traceSignal.signal, ready: Promise.resolve(anchor), async readFinalCut({ onAuthenticatedReceipt }) {
              const window = { sessionGuid, computer: "fixture", afterOrdinal: "0", throughOrdinal: "4", finalDrainProven: true,
                loss: { events: 0, logBuffers: 0, realtimeBuffers: 0 },
                events: [1, 2, 3, 4].map(ordinal => {
                  const started = ordinal <= 2;
                  const subject = ordinal === 1 || ordinal === 4 ? host : worker;
                  return { provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: "fixture", id: started ? 1 : 2, recordId: String(ordinal),
                    fields: { pid: subject.pid, createdFileTime: subject.createdFileTime, image: subject.image,
                      processSequence: subject === host ? "1" : "2", parentPid: ordinal === 2 ? host.pid : 0,
                      parentProcessSequence: ordinal === 2 ? "1" : "0" } };
                }) };
              const windowBytes = Buffer.from(JSON.stringify(window));
              const expectedNonce = hash("nonce-" + sessionGuid + (restart ? "-restart" : ""));
              const receipt = Buffer.from(JSON.stringify({ scope: "certops-adcs-store-native-process-trace-v1", kind: "final",
                binding: processBinding, anchor, nonce: expectedNonce, lossFileTime: lossTime, windowSha256: hash(windowBytes) }));
              onAuthenticatedReceipt({ receiptBase64: receipt.toString("base64"), signatureBase64: sign(null, receipt, etwKey.privateKey).toString("base64") },
                windowBytes, expectedNonce);
              this.lossSignalReceipt = { retained: true };
              return window;
            } }, async bindLossReader() {}, async interruptOriginalReader({ fault }, callback) {
              await callback();
              holder.interrupts += 1;
              return { ...fault, lossFileTime: lossTime };
            } },
            securityReader: { lifetimeId: sourceLifetimeId, signal: security.signal, ready: Promise.resolve(), identity: {},
              interrupt() { security.abort(new Error("original security cut")); } },
          };
        }
        const reader = exitedChild(), handle = exitedChild(), compensation = exitedChild(), controller = exitedChild();
        await Promise.all([reader.exited, handle.exited, compensation.exited, controller.exited]);
        let mode = "stopped", liveHost = null, nativeReads = 0;
        const service = { name: "TokenTimerAgent", account: "LocalSystem" };
        const stopped = { ...service, state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
        const capture = { signal: new AbortController().signal, stopped: false, async start() {}, async read() { return capture.readNow(); },
          async stop() { capture.stopped = true; holder.trace.push({ event: "stop" }); return { drained: true, captureId }; } };
        const ca = { signal: new AbortController().signal, stopped: false, async start() {}, async read() { return ca.readNow(); },
          async stop() { ca.stopped = true; holder.trace.push({ event: "stop" }); return { drained: true, coverageId }; } };
        let captureReads = 0, caReads = 0;
        const snap = (orders, keygens, accepts) => {
          const events = [];
          const append = event => events.push({ sequence: events.length + 1, ...event });
          let callId = 0;
          const observeKey = (api, nameKind, process) => {
            const handleCorrelation = "1".repeat(64);
            for (const operation of ["create", "finalize", "free"]) {
              callId += 1;
              const common = { tid: 42, callId, operation: api + "-" + operation, invocationFingerprint: hash(String(callId)) };
              const identity = { pid: process.pid, createdFileTime: process.createdFileTime };
              append({ kind: "cng-api-entry", evidence: { ...identity, payload: operation === "create" ? { ...common, nameKind } : common } });
              append({ kind: "cng-api-return", evidence: { ...identity, payload: { ...common, status: "00000000", handleCorrelation } } });
            }
          };
          observeKey("ncrypt", "ephemeral", originalHost);
          observeKey("bcrypt", "ephemeral", originalHost);
          append({ kind: "baseline" });
          for (let key = 0; key < keygens; key += 1) observeKey("ncrypt", "non-null", originalWorker);
          return { captureId, coverageComplete: true, orders, keygens, accepts, cngEvidence: { captureId, candidateSha256: packageSha256, events } };
        };
        capture.readNow = () => {
          captureReads += 1;
          if (captureReads === 1) return snap(0, 0, 0);
          if (captureReads === 2) return snap(1, 1, 0);
          const orders = defect === "secondOrder" ? 2 : 1;
          const accepts = saved ? 1 : (defect === "preSaveAccept" ? 1 : 0);
          return snap(orders, 1, accepts);
        };
        const caSnap = baseline => baseline ? { source: "independent-ca", coverageComplete: true, coverageId, dnsName, ordersForDns: 0, finalizedOrdersForDns: 0 } :
          { source: "independent-ca", coverageComplete: true, coverageId, dnsName, ordersForDns: 1, finalizedOrdersForDns: 1, orderId: hash("order-" + dnsName), fingerprintSha256: fingerprint };
        ca.readNow = () => { caReads += 1; return caSnap(caReads === 1); };
        const scm = { exited: controller.exited, async readService() {
          holder.trace.push({ event: "scm", live: capture.stopped !== true && ca.stopped !== true });
          if (defect === "stoppedAfterObservers" && capture.stopped !== true && ca.stopped !== true) {
            return { ...service, state: "Running", startType: "Manual", pid: originalHost.pid, createdFileTime: originalHost.createdFileTime };
          }
          if (mode === "running") return { ...service, state: "Running", startType: "Manual", pid: liveHost.pid, createdFileTime: liveHost.createdFileTime };
          return stopped;
        }, async enableAndStart() { liveHost = { pid: restartHost.pid, createdFileTime: restartHost.createdFileTime }; mode = "running"; },
        async disableAfterLoss() { mode = "stopped"; }, async restoreAfterFailure() { mode = "stopped"; },
        async readNativeFileTime() { nativeReads += 1; return nativeReads === 1 ? ft(now - 30000) : ft(now - 8000); } };
        const order = { source: "independent-ca", dnsName, coverageComplete: true, ordersForDns: 1, finalizedOrdersForDns: 1,
          orderId: hash("order-" + dnsName), fingerprintSha256: fingerprint };
        const journalBase = { jobId: ids.job, requestSha256, containerName, csrSpkiSha256: spki };
        const originalClaim = { jobId: ids.job, claimId: ids.claim, enrollmentId: ids.enrollment, requestSha256, containerName };
        const transport = saved ? { faultMode: "committed-ack-loss", deliveryRestored: false, fingerprintSha256: fingerprint,
          evidenceSha256: hash("issued-evidence"), jobId: ids.job, claimId: ids.claim, refusedEvidence: 0, forwardedEvidence: 1,
          mismatchedResults: 0, enrollmentId: ids.enrollment, requestSha256, containerName, receiptId: ids.receipt,
          clientEvidenceId: hash("client-evidence"), acknowledgementLostAtUnixMs: now - 32000, commitObservedAtUnixMs: now - 35000 } :
          { certificateDeliveryRestored: false, fingerprintSha256: fingerprint, orderId: order.orderId, refusedAtUnixMs: now - 32000,
            refusedIssuedCertificate: 1, deliveredIssuedCertificate: 0 };
        const selected = { jobId: ids.continuation, claimId: ids.continuationClaim, originalJobId: ids.job, enrollmentId: ids.enrollment,
          requestSha256, containerName };
        const continuation = { async selectContinuation() { return { jobId: defect === "reuseJob" ? ids.job : ids.continuation }; },
          async readContinuationClaim() { return selected; }, async readController() {
            return { memberVmId: binding.memberVmId, captureId, originalJobId: ids.job, jobId: ids.continuation, claimId: ids.continuationClaim,
              enrollmentId: ids.enrollment, requestSha256, containerName, state: saved ? "installed" : "uncertain",
              provisioningRegistrations: 1, promotions: saved ? 1 : 0, fingerprintSha256: saved ? fingerprint : null, serviceVerified: false };
          } };
        return {
          dnsName, signal: new AbortController().signal, capture, caObservation: ca,
          async inspectHost() { return { noIis: defect !== "iisPresent" }; },
          async inspectKey({ containerName: inspectedContainer }) {
            return {
              containerName: inspectedContainer,
              keySpkiSha256: defect === "wrongKeySpki" ? "0".repeat(64) : spki,
              machineKey: defect !== "userKey",
              nonExportable: defect !== "exportableKey",
              keyPossessionVerified: defect !== "noPossession",
            };
          },
          noteOriginalRunning() { liveHost = { pid: originalHost.pid, createdFileTime: originalHost.createdFileTime }; mode = "running"; },
          interruption: witness({ restart: false, sessionGuid: sessions.original, sourceLifetimeId: sourceIds.original, host: originalHost,
            worker: originalWorker, faultTime: ft(now - 30000), lossTime: ft(now - 25000), workerExit: ft(now - 20000), hostExit: ft(now - 15000) }),
          restartInterruption: witness({ restart: true, sessionGuid: sessions.restart, sourceLifetimeId: sourceIds.restart, host: restartHost,
            worker: restartWorker, faultTime: ft(now - 8000), lossTime: ft(now - 6000), workerExit: ft(now - 4000), hostExit: ft(now - 2000) }),
          async readRefusal() {
            return { expectedJobId: ids.job, expectedRequestSha256: requestSha256, dnsName, order, transport,
              ...(saved ? { originalClaim } : {}), async readHeldCheckpoint() {
                return { journal: { ...journalBase, state: saved ? "issued" : "submitting", ...(saved ? { certificatePem: leafPem.toString() } : {}) },
                  store: { status: "absent", fingerprintSha256: fingerprint } };
              } };
          },
          termination: { readers: [reader.child], handles: [handle.child], compensation: compensation.exited, scm,
            readContext: { binding: processBinding, service, signal: new AbortController().signal } },
          restart: { recovery: { capture, ...continuation }, readInstalled() {
            return { scope: "acme-store-signed-installed-readback", memberVmId: binding.memberVmId, archiveSha256: packageSha256,
              service: { hostLifetime: { ...restartHost, sid: "S-1-5-18" }, workerLifetime: { ...restartWorker, sid: "S-1-5-18" } } };
          }, scm, service, binding: processBinding, acmeBinding: binding, observer: { async checkAfterRestart() { return { fingerprintSha256: fingerprint }; } },
          ...(saved ? { results: { expectContinuation({ jobId }) { assert.equal(jobId, ids.continuation); }, restoreDelivery() {}, readContinuationClaim: () => selected } } : {}),
          original: { expectedJobId: ids.job, expectedRequestSha256: requestSha256, journal: journalBase, ...(saved ? { originalClaim } : {}) },
          originalInstalled: { scope: "acme-store-signed-installed-readback", memberVmId: binding.memberVmId, archiveSha256: packageSha256,
            service: { hostLifetime: { ...originalHost, sid: "S-1-5-18" }, workerLifetime: { ...originalWorker, sid: "S-1-5-18" } } },
          readHeldCheckpoint() {
            return { journal: { ...journalBase, state: saved ? "installed" : "submitting", ...(saved ? { certificatePem: leafPem.toString() } : {}) },
              store: { status: saved ? "complete" : "absent", ...(saved ? { store: defect === "wrongStore" ? "LocalMachine\\WebHosting" : "LocalMachine\\My" } : {}), fingerprintSha256: fingerprint } };
          } },
        };
      },
    } };
  }
  const success = campaignFor();
  const proofs = await qualifyCrashRecovery(success.campaign);
  assert.deepEqual(success.holder.seen, [
    { phase: "after-finalization-before-save" },
    { phase: "after-save-upload-lost", faultMode: "committed-ack-loss" },
  ]);
  assert.equal(proofs.length, 2);
  assert.equal(verifyCrashRecovery(proofs[0]), true);
  assert.equal(verifyCrashRecovery(proofs[1]), true);
  assert.equal(proofs[0].recovered.outcome, "uncertain");
  assert.equal(proofs[0].fault.evidenceUploadDropped, false);
  assert.equal(proofs[0].after.accepts, proofs[0].atFault.accepts);
  assert.equal(proofs[0].after.orders, 1);
  assert.equal(proofs[1].recovered.outcome, "installed");
  assert.equal(proofs[1].fault.evidenceUploadDropped, true);
  assert.equal(proofs[1].after.accepts - proofs[1].atFault.accepts, 1);
  assert.notEqual(proofs[0].before.captureId, proofs[1].before.captureId);
  assert.equal(success.holder.interrupts, 4);
  assert.equal(fs.readFileSync(logPath, "utf8").trim().split(/\n/).filter(Boolean).length, 2);
  assert.ok(success.holder.trace.some(entry => entry.event === "stop"));
  assert.ok(success.holder.trace.filter(entry => entry.event === "scm").every(entry => entry.live));
  await assert.rejects(qualifyCrashRecovery(campaignFor("sid").campaign), /S-1-5-18/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("stoppedAfterObservers").campaign), /not stopped|after an observer stops/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("reuseSession").campaign), /cannot reuse original process drainage/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("reuseJob").campaign), /fresh continuation/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("secondOrder").campaign), /another order/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("preSaveAccept").campaign), /strictly equal/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("iisPresent").campaign), /strictly equal/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("wrongKeySpki").campaign), /strictly equal/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("userKey").campaign), /strictly equal/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("exportableKey").campaign), /strictly equal/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("noPossession").campaign), /strictly equal/);
  await assert.rejects(qualifyCrashRecovery(campaignFor("wrongStore").campaign), /strictly equal/);
});
