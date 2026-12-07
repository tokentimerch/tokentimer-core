"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const { readFileSync } = fs;
const { createRequire } = require("node:module");
const path = require("node:path");
const { tmpdir } = require("node:os");
const { PassThrough } = require("node:stream");
const test = require("node:test");
const { compileFunction } = require("node:vm");
const { openStoreCaAuditCutProcess } = require("../store-ca-audit-cut-process.cjs");
const { verifySignedIisIntakeForCa } = require("./prepare-signed-iis-intake.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const record = value => {
  const bytes = Buffer.from(JSON.stringify(value));
  return { bytes, sha256: hash(bytes) };
};
const now = Date.parse("2026-12-04T01:00:00Z");
const caVmId = "10000000-0000-4000-8000-000000000002";
const memberSid = "S-1-5-21-1-2-3-1006";

function fixture({ editPlan, editReceipt, editStaged, stagedMedia } = {}) {
  const leaseCreatedAt = "2026-12-04T00:00:00.0000000+00:00";
  const expiresAt = "2026-12-04T04:00:00.0000000+00:00";
  const resourceGroupId = "/subscriptions/10000000-0000-4000-8000-000000000001/resourceGroups/tt-certops-420-1";
  const workflowCommit = "a".repeat(40);
  const media = { sourceCommit: "b".repeat(40), standardIisVersion: "0.21.0-rc.2", custodyReceiptSha256: hash("custody"),
    archiveSha256: hash("archive"), launcherSha256: hash("launcher"), policySha256: hash("policy"), ...stagedMedia?.media };
  const preparation = { workflowCommit: "c".repeat(40), receiptSha256: hash("preparation"),
    memberVmIdSha256: hash("member UUID"), memberMachineSidSha256: hash(memberSid), expiresAt };
  const observerCollector = { scope: "signed-iis-observer-collector-media-v1", mediaSourceCommit: media.sourceCommit,
    archiveSha256: media.archiveSha256, binarySha256: hash("collector"), publisherLeafSha256: hash("publisher"), nativeAdmission: false,
    expiresAt: "2026-12-04T03:00:00Z" };
  const manifestRecord = record({ schema: "certops-adcs-signed-iis-transfer-v1", workflowCommit, media, preparation, observerCollector });
  const originRecord = record({ scope: "signed-iis-receiver-bootstrap-readback-v1", reviewer: "tokentimerch", runId: "431", attempt: "1",
    prepareRunId: "420", prepareAttempt: "1", prepareWorkflowCommit: preparation.workflowCommit, workflowCommit,
    originReceiptSha256: preparation.receiptSha256, manifestSha256: manifestRecord.sha256, expiresAt,
    memberVmIdSha256: preparation.memberVmIdSha256, caVmIdSha256: hash(caVmId), rootCaCertificateSha256: hash("root"),
    resourceGroupSha256: hash(resourceGroupId),
    custodyReceiptSha256: media.custodyReceiptSha256, mediaSourceCommit: media.sourceCommit });
  const stem = "tokentimer-agent-" + media.standardIisVersion + "-windows-amd64";
  const selected = ["bin/tokentimer-agent-host-amd64.exe", "runtime/amd64/node.exe", "bin/tokentimer-agent.js",
    "src/index.js", "package.json", "src/capabilities/qualified-capabilities.json"];
  const inventoryRecord = stagedMedia?.inventoryRecord ?? record({ schemaVersion: 1, architecture: "amd64", version: media.standardIisVersion,
    sourceCommit: media.sourceCommit, archive: { sha256: media.archiveSha256 },
    files: selected.map(relative => ({ path: "package/" + relative, sha256: hash(relative), size: relative.length })) });
  const plan = { scope: "signed-iis-private-intake-plan-v1", resourceGroupId, resourceGroupSha256: hash(resourceGroupId),
    receiverRunId: "431", receiverAttempt: "1", receiverWorkflowCommit: workflowCommit, prepareWorkflowCommit: preparation.workflowCommit,
    receiverReadbackSha256: originRecord.sha256, manifestSha256: manifestRecord.sha256, leaseCreatedAt, expiresAt,
    memberVmIdSha256: preparation.memberVmIdSha256, memberMachineSidSha256: preparation.memberMachineSidSha256,
    custodyReceiptSha256: media.custodyReceiptSha256,
    custodyReceiptBase64: (stagedMedia?.approved ?? Buffer.from("custody")).toString("base64"),
    version: media.standardIisVersion,
    acceptanceRuntimeSha256: hash("member runtime"), ciphertextSha256: hash("ciphertext"),
    observerCollectorSha256: record(observerCollector).sha256, observerCollectorPeSha256: observerCollector.binarySha256,
    observerCollectorExpiresAt: observerCollector.expiresAt,
    files: { [stem + ".tgz"]: media.archiveSha256, [stem + ".inventory.json"]: inventoryRecord.sha256,
      [stem + ".inventory.json.p7"]: hash("signed inventory"), [stem + ".cdx.json"]: hash("sbom"),
      "tokentimer-agent-launcher.exe": media.launcherSha256, "launcher-policy.json": media.policySha256,
      "package-receipt.json": hash("package receipt"), "launcher-receipt.json": hash("launcher receipt"), ...stagedMedia?.files }, ...editPlan };
  const intakePlan = record(plan);
  const staged = record({ scope: "signed-iis-live-intake-staged-readback-v1", planSha256: intakePlan.sha256,
    manifestSha256: manifestRecord.sha256, memberVmIdSha256: plan.memberVmIdSha256, packageSha256: media.archiveSha256,
    inventorySha256: plan.files[stem + ".inventory.json"],
    installedFilesSha256: hash(JSON.stringify(selected.map(relative => ({ relative, sha256: hash(relative) })))),
    observerCollectorSha256: plan.observerCollectorSha256, observerCollectorPeSha256: plan.observerCollectorPeSha256,
    qualificationPassed: false, ...editStaged });
  const memberIntake = record({ scope: "signed-iis-member-intake-readback-v1", planSha256: intakePlan.sha256,
    manifestSha256: manifestRecord.sha256, receiverRunId: plan.receiverRunId, ciphertextSha256: plan.ciphertextSha256,
    status: "passed", qualificationPassed: false, serviceAbsentBefore: true, serviceAbsentAfter: true, mediaVerified: true,
    cleanupVerified: true, acceptanceRuntimeSha256: plan.acceptanceRuntimeSha256,
    liveStagedReadbackBase64: staged.bytes.toString("base64"), liveStagedReadbackSha256: staged.sha256,
    memberMachineSidSha256: plan.memberMachineSidSha256, ...editReceipt });
  return { manifestRecord, originRecord, intakePlan, memberIntake, inventoryRecord };
}

test("CA admission can read the exact scoped IIS member intake and its nested media readback", () => {
  const records = fixture();
  const joined = verifySignedIisIntakeForCa(records, now);
  assert.equal(joined.memberIntakeSha256, records.memberIntake.sha256);
  assert.equal(joined.manifestSha256, records.manifestRecord.sha256);
  assert.equal(joined.packageSha256, hash("archive"));
  assert.equal(joined.observerCollectorPeSha256, hash("collector"));
  assert.equal(joined.caVmIdSha256, hash(caVmId));
  assert.equal(joined.memberMachineSidSha256, hash(memberSid));
  assert.equal(joined.qualificationPassed, false);
});

test("synthetic staged files pass the full guest CLI into CA admission and reject altered measurements", t => {
  const directory = fs.mkdtempSync(path.join(tmpdir(), "tt-iis-guest-fixture-"));
  t.after(() => {
    fs.rmSync(directory, { recursive: true });
    assert.equal(fs.existsSync(directory), false);
  });
  const files = {};
  const put = (name, value) => {
    const bytes = Buffer.from(typeof value === "string" ? value : JSON.stringify(value));
    fs.writeFileSync(path.join(directory, name), bytes);
    return files[name] = hash(bytes);
  };
  const source = "b".repeat(40), workflow = "c".repeat(40), version = "0.21.0-rc.2";
  const stem = `tokentimer-agent-${version}-windows-amd64`;
  const archiveSha256 = put(stem + ".tgz", "synthetic archive");
  const policySha256 = put("launcher-policy.json", { version });
  const launcherSha256 = put("tokentimer-agent-launcher.exe", "synthetic launcher");
  const selected = ["bin/tokentimer-agent-host-amd64.exe", "runtime/amd64/node.exe", "bin/tokentimer-agent.js",
    "src/index.js", "package.json", "src/capabilities/qualified-capabilities.json"];
  const inventory = { schemaVersion: 1, architecture: "amd64", sourceCommit: source, version, archive: { sha256: archiveSha256 },
    files: selected.map(relative => ({ path: "package/" + relative, sha256: hash(relative), size: relative.length })) };
  put(stem + ".inventory.json", inventory);
  const inventoryRecord = require("../../../scripts/certops-adcs-store-media-preflight")
    .measureRegularFile(path.join(directory, stem + ".inventory.json"), 16 << 20, true);
  const cmsSha256 = put(stem + ".inventory.json.p7", "synthetic CMS");
  const sbomSha256 = put(stem + ".cdx.json", "synthetic SBOM");
  const pkg = { encryptedHandoffSha256: "5".repeat(64), sourceCommit: source, workflowCommit: workflow, runId: "10",
    runAttempt: "1", architecture: "amd64", disposition: "lab-only", launcherRequiredBeforeInstallation: true,
    archive: stem + ".tgz", archiveSha256, launcherPolicySha256: policySha256, inventorySha256: inventoryRecord.sha256,
    cmsSha256, sbomSha256 };
  const launcher = { encryptedHandoffSha256: "6".repeat(64), sourceCommit: source, workflowCommit: workflow,
    runId: "20", runAttempt: "1", architecture: "amd64", disposition: "lab-only",
    launcher: "tokentimer-agent-launcher.exe", signedLauncherSha256: launcherSha256, packageWorkflowCommit: workflow,
    packageRunId: "10", packageRunAttempt: "1", packageArtifactId: "11", launcherPolicySha256: policySha256 };
  const packageReceiptSha256 = put("package-receipt.json", pkg);
  const launcherReceiptSha256 = put("launcher-receipt.json", launcher);
  const approved = Buffer.from(JSON.stringify({ channel: "windows-amd64-fresh-install-lab-only", sourceCommit: source,
    workflowCommit: workflow, packageRun: "10", packageAttempt: "1", packageArtifactId: "11",
    packageArtifactDigest: "sha256:" + "1".repeat(64), packageSha256: archiveSha256, packageReceiptSha256,
    launcherRun: "20", launcherAttempt: "1", launcherArtifactId: "21", launcherArtifactDigest: "sha256:" + "2".repeat(64),
    launcherSha256, launcherReceiptSha256, policySha256, issuerSha256: "3".repeat(64),
    packagePublisherLeafSha256: "4".repeat(64), launcherPublisherLeafSha256: "4".repeat(64),
    packageOfflinePublisherNotAfterUtc: "2099-01-01T00:00:00Z" }));
  const records = fixture({ stagedMedia: { approved, files, inventoryRecord,
    media: { sourceCommit: source, custodyReceiptSha256: hash(approved), archiveSha256, launcherSha256, policySha256 } } });

  const planFile = path.join(directory, "plan.json");
  fs.writeFileSync(planFile, records.intakePlan.bytes);
  const guestPlan = `C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\.intake-run-${"a".repeat(32)}\\plan.json`;
  const guestMedia = `C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\.intake-${"b".repeat(32)}\\media`;
  const translate = file => {
    if (file === guestPlan) return planFile;
    if (file === guestMedia) return directory;
    assert.ok(file.startsWith(guestMedia + "\\"), "Only synthetic guest paths are mapped");
    return path.join(directory, file.slice(guestMedia.length + 1));
  };
  const filename = require.resolve("../../../scripts/signed-iis-installed-lifetime.cjs");
  const actual = createRequire(filename);
  const preflight = actual("./certops-adcs-store-media-preflight");
  function runGuest(planSha = records.intakePlan.sha256, planPath = guestPlan, guestNow = now) {
    const module = { exports: {} }, output = [];
    const guestProcess = { platform: "win32", argv: ["node", filename, "--verify-live-intake", planPath, planSha, guestMedia],
      stdout: { write: bytes => output.push(bytes) }, exitCode: 0 };
    const guestRequire = name => {
      if (name !== "./certops-adcs-store-media-preflight") return actual(name);
      return { ...preflight, measureRegularFile: (file, ...args) => preflight.measureRegularFile(translate(file), ...args),
        verifyStagedMedia: (bytes, options) => preflight.verifyStagedMedia(bytes, { ...options,
          packageStage: translate(options.packageStage), packageReceiptPath: translate(options.packageReceiptPath),
          launcherReceiptPath: translate(options.launcherReceiptPath), launcherPath: translate(options.launcherPath) }) };
    };
    guestRequire.main = module;
    class Clock extends Date { static now() { return guestNow; } }
    compileFunction(readFileSync(filename, "utf8"), ["require", "module", "exports", "process", "Date"], { filename })
      (guestRequire, module, module.exports, guestProcess, Clock);
    return { output: output.join(""), exitCode: guestProcess.exitCode };
  }
  const result = runGuest();
  assert.equal(result.exitCode, 0);
  const produced = Buffer.from(result.output.trimEnd());
  assert.equal(JSON.parse(produced).qualificationPassed, false);
  const receipt = JSON.parse(records.memberIntake.bytes);
  receipt.liveStagedReadbackBase64 = produced.toString("base64");
  receipt.liveStagedReadbackSha256 = hash(produced);
  records.memberIntake = record(receipt);
  assert.equal(verifySignedIisIntakeForCa(records, now).qualificationPassed, false);
  const { input } = continuationFixture(caFixture({ memberRecords: records }).options);
  const { prepareSignedIisRoleProvisioning } = require("./prepare-signed-iis-role-provisioning.cjs");
  const { inventoryRecord: admittedInventory, ...rest } = records;
  const approvalInputs = { ...input };
  delete approvalInputs.now;
  const provision = { ...approvalInputs, clock: () => now, memberRecords: rest, inventoryRecord: admittedInventory };
  const bundle = prepareSignedIisRoleProvisioning(provision);
  assert.equal(bundle.inventorySha256, inventoryRecord.sha256);
  assert.equal(bundle.qualificationPassed, false);
  const stage = (name, files) => {
    const root = path.join(directory, name);
    fs.mkdirSync(root);
    for (const [file, bytes] of Object.entries(files)) fs.writeFileSync(path.join(root, file), bytes, { flag: "wx" });
    return (file, limit) => preflight.measureRegularFile(path.join(root, file), limit, true);
  };
  const { readIisContinuationFiles, readIisContinuationPermit } = require("./prepare-signed-iis-continuation.cjs");
  const memberRead = stage("member-role", bundle.memberFiles);
  const loaded = readIisContinuationFiles(memberRead);
  assert.equal(readIisContinuationPermit({ ...loaded, approvalPublicKey: input.approvalPublicKey,
    approvalSpkiSha256: input.approvalSpkiSha256, now }).admitted.memberIntakeSha256, records.memberIntake.sha256);
  const caRead = stage("ca-role", bundle.caFiles);
  const ca = require("./run-signed-iis-ca-bridge.cjs").loadSignedIisCaBridgeInputs(caRead);
  assert.equal(ca.role.records.inventoryRecord, inventoryRecord.sha256);
  assert.equal(Object.hasOwn(ca.role, "trust"), false);
  const independentlyApprovedTrust = JSON.parse(input.caTrustBytes);
  const caResult = require("./signed-iis-ca-observation.cjs").readOriginalIisCaRole({ ...ca, trust: independentlyApprovedTrust }, now);
  assert.equal(caResult.source.receiverManifestSha256, records.manifestRecord.sha256);
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision, inventoryRecord: record({ foreign: true }) }));
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision, approvalSpkiSha256: hash("foreign key") }));
  const foreignInventory = Buffer.from("foreign inventory");
  fs.writeFileSync(path.join(directory, "ca-role", "admitted-inventory.json"), foreignInventory);
  assert.throws(() => require("./run-signed-iis-ca-bridge.cjs").loadSignedIisCaBridgeInputs(caRead));
  const forgedRole = { ...ca.role, records: { ...ca.role.records, inventoryRecord: hash(foreignInventory) } };
  fs.writeFileSync(path.join(directory, "ca-role", "bridge-role.json"), JSON.stringify(forgedRole));
  const forged = require("./run-signed-iis-ca-bridge.cjs").loadSignedIisCaBridgeInputs(caRead);
  assert.throws(() => require("./signed-iis-ca-observation.cjs").readOriginalIisCaRole({ ...forged, trust: independentlyApprovedTrust }, now));
  fs.writeFileSync(path.join(directory, "member-role", "admitted-inventory.json"), "foreign inventory");
  assert.throws(() => readIisContinuationPermit({ ...readIisContinuationFiles(memberRead),
    approvalPublicKey: input.approvalPublicKey, approvalSpkiSha256: input.approvalSpkiSha256, now }));
  assert.deepEqual(runGuest("0".repeat(64)), { output: "", exitCode: 1 });
  assert.deepEqual(runGuest(records.intakePlan.sha256, "C:\\unprotected\\plan.json"), { output: "", exitCode: 1 });
  assert.deepEqual(runGuest(records.intakePlan.sha256, guestPlan, Date.parse("2026-12-04T04:00:00Z")),
    { output: "", exitCode: 1 });
  assert.deepEqual(runGuest(records.intakePlan.sha256, guestPlan, Date.parse("2026-12-04T03:00:00Z")),
    { output: "", exitCode: 1 });
  fs.writeFileSync(path.join(directory, stem + ".inventory.json"), "tampered inventory");
  assert.deepEqual(runGuest(), { output: "", exitCode: 1 });
  const changed = JSON.parse(produced);
  changed.installedFilesSha256 = hash("different selection");
  const altered = Buffer.from(JSON.stringify(changed));
  records.memberIntake = record({ ...receipt, liveStagedReadbackBase64: altered.toString("base64"),
    liveStagedReadbackSha256: hash(altered) });
  assert.throws(() => verifySignedIisIntakeForCa(records, now), /differs from the admitted inventory/);
});

test("installed readback takes the CA pin from the receiver origin, not the transfer manifest", () => {
  const { bindInstalledReadbackToIntake } = require("../../../scripts/signed-iis-installed-lifetime.cjs");
  const records = fixture();
  assert.equal(bindInstalledReadbackToIntake(records, now).rootCaCertificateSha256, hash("root"));
  const origin = JSON.parse(records.originRecord.bytes);
  delete origin.rootCaCertificateSha256;
  records.originRecord = record(origin);
  const plan = JSON.parse(records.intakePlan.bytes);
  plan.receiverReadbackSha256 = records.originRecord.sha256;
  records.intakePlan = record(plan);
  assert.throws(() => bindInstalledReadbackToIntake(records, now));
});

// Ephemeral review key and in-memory streams. No live endpoint, CA audit
// events, or qualification verdict are produced by these protocol tests.
function caFixture({ editSource, editAudit, eventId = 4886, memberRecords = fixture() } = {}) {
  const member = verifySignedIisIntakeForCa(memberRecords, now);
  const plan = JSON.parse(memberRecords.intakePlan.bytes);
  const origin = JSON.parse(memberRecords.originRecord.bytes);
  const audit = record({ scope: "protected-native-ca-audit-cut-v1", computer: "tt-ca.lab.certops.test",
    caName: "TTQualificationRoot", expiresUtc: plan.expiresAt,
    resourceId: plan.resourceGroupId + "/providers/Microsoft.Compute/virtualMachines/domain-ca",
    caVmId, readerSid: memberSid, lifetimeId: "a".repeat(32), pid: 123,
    floor: "100", creationFileTime: "134401703132510624", ...editAudit });
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const cutSignerSpkiSha256 = hash("fixture cut signer pin");
  const roleModuleSha256 = hash("fixture IIS JEA module");
  const readerScriptSha256 = hash("fixture stock reader");
  const source = record({ scope: "signed-iis-ca-role-source-readback-v1",
    observedAt: "2026-12-04T00:50:00Z", expiresAt: member.expiresAt,
    receiverManifestSha256: member.manifestSha256, receiverReadbackSha256: member.receiverReadbackSha256,
    preparationSha256: origin.originReceiptSha256, caVmIdSha256: member.caVmIdSha256,
    memberVmIdSha256: member.memberVmIdSha256, memberMachineSidSha256: member.memberMachineSidSha256,
    capsuleSha256: hash("fixture CA capsule"), auditManifestSha256: audit.sha256, readerScriptSha256, roleModuleSha256,
    fileIdentitySha256: hash("fixture file identity"), baselineSha256: hash("fixture baseline"), cutSignerSpkiSha256,
    lifetimeId: "a".repeat(32), certSvcPid: 123, certSvcCreationFileTime: "134401703132510624",
    logCreationUtcTicks: "639015938050000000", ...editSource });
  const trust = { sourceReviewerPublicKey: publicKey.export({ type: "spki", format: "pem" }),
    sourceReviewerSpkiSha256: hash(publicKey.export({ type: "spki", format: "der" })),
    collectorReviewerSpkiSha256: hash("fixture collector pin"), retentionSpkiSha256: hash("fixture retention pin"),
    priorStoreCutSignerSpkiSha256: hash("fixture calibration pin") };
  const sourceReview = { receiptBase64: source.bytes.toString("base64"),
    signatureBase64: sign(null, source.bytes, privateKey).toString("base64") };
  const originalSession = { runspaceId: "10000000-0000-4000-8000-000000000003", endpointName: "TokenTimerSignedIisCa-420-1",
    languageMode: "NoLanguage", authenticationType: "Kerberos", callerSid: memberSid,
    effectiveSid: memberSid, primarySid: memberSid, caVmId, roleModuleSha256, administrativeGroups: false };
  const child = new EventEmitter();
  Object.assign(child, { pid: 321, exitCode: null, signalCode: null,
    stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
  child.kill = () => { child.killed = true; };
  const state = { session: originalSession, releases: 0, startOptions: [], nativeRequest: [], rawResponses: [] };
  const stop = new AbortController();
  const options = { memberRecords, sourceReview, trust, auditManifest: audit.bytes,
    readEndpointIdentity: () => state.session, signal: stop.signal, clock: () => now };
  const file = require.resolve("./signed-iis-ca-observation.cjs");
  const actual = createRequire(file);
  const module = { exports: {} };
  compileFunction(readFileSync(file, "utf8"), ["require", "module", "exports"], { filename: file })(name => {
    if (name !== "../store-native-reader-process.cjs") return actual(name);
    return { CA_READER_SCRIPT: "Read-NativeCaContinuousAuditCut.ps1", async startSignedIisCaAuditCutReader(input) {
      state.startOptions.push(input);
      const binding = input.auditBinding;
      const reader = openStoreCaAuditCutProcess({ child, binding, signal: input.signal });
      function send(value) {
        const bytes = Buffer.from(JSON.stringify(value) + "\r\n");
        child.stdout.write(bytes);
        return bytes.subarray(0, -1);
      }
      send({ scope: "native-ca-audit-cut-ready-v1", lifetimeId: binding.lifetimeId,
        last: binding.floor, auditMask: 3, filter: 127, nativeAdmission: false });
      child.stdin.on("data", bytes => {
        const request = JSON.parse(bytes);
        state.nativeRequest.push(request);
        const recordId = String(BigInt(request.afterRecordId) + 1n);
        state.rawResponses.push(send({ ...request, scope: "native-ca-audit-cut-response-v1",
          throughRecordId: recordId, oldestRecordId: "1", logCreationUtcTicks: binding.logCreationUtcTicks,
          originalPid: binding.pid, originalCreationFileTime: binding.creationFileTime,
          fileIdentitySha256: binding.fileIdentitySha256, auditMask: 3, filter: 127,
          records: [{ recordId, eventId }], nativeAdmission: false }));
      });
      return { reader, async release() { state.releases++; reader.close(); } };
    } };
  }, module, module.exports);
  const request = (sequence, nonce = "3".repeat(64)) => ({ sequence, nonce, lifetimeId: "a".repeat(32) });
  return { options, child, state, request, create: module.exports.createSignedIisCaObservation };
}

function continuationFixture(options) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const approvalPublicKey = publicKey.export({ type: "spki", format: "pem" });
  const approvalSpkiSha256 = hash(publicKey.export({ type: "spki", format: "der" }));
  const certificatePem = readFileSync(require("node:path").join(__dirname,
    "../../../packages/agent/src/verify/fixtures/selfsigned.crt.pem"), "utf8");
  const endpoint = (suffix, port) => ({ site: `TTADCS-${suffix}-rsa2048`,
    servername: `certops-adcs-${suffix}-rsa2048.example.test`,
    port, owner: suffix[0].repeat(32), expectedFingerprint: hash(suffix), certificatePem });
  const config = { mediaStage: `C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\.intake-${"a".repeat(32)}\\media`,
    pwsh: `C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\.intake-run-${"b".repeat(32)}\\pwsh\\pwsh.exe`,
    plan: { installedApp: "C:\\Program Files\\TokenTimerAgent\\app", configDir: "C:\\Program Files\\TokenTimerAgent\\state",
      preparedOrigin: "https://10.64.0.6", caOptions: [], tls: endpoint("aaaaaaaaaa", 41443), controlTls: endpoint("bbbbbbbbbb", 42443) } };
  const encode = value => Buffer.from(JSON.stringify(value));
  const configBytes = encode(config), caSourceReviewBytes = encode(options.sourceReview), caTrustBytes = encode(options.trust);
  const nativeRoleBytes = encode({ scope: "signed-iis-native-member-role-v1" });
  const { memberRecords, auditManifest: caAuditManifest } = options;
  const permit = { schema: "signed-iis-native-continuation-admission-v1",
    manifestSha256: memberRecords.manifestRecord.sha256, originSha256: memberRecords.originRecord.sha256,
    intakePlanSha256: memberRecords.intakePlan.sha256, memberIntakeSha256: memberRecords.memberIntake.sha256,
    configSha256: hash(configBytes), caSourceReviewSha256: hash(caSourceReviewBytes), caTrustSha256: hash(caTrustBytes),
    caAuditManifestSha256: hash(caAuditManifest), nativeRoleSha256: hash(nativeRoleBytes),
    expiresAt: JSON.parse(memberRecords.originRecord.bytes).expiresAt };
  const signed = value => {
    const bytes = encode(value);
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64") };
  };
  const input = { admission: signed(permit), approvalPublicKey, approvalSpkiSha256, memberRecords, configBytes,
    caSourceReviewBytes, caTrustBytes, caAuditManifest, nativeRoleBytes, now };
  return { input, permit, signed, config, encode, approvalSpkiSha256 };
}

function roleFixture(memberRecords = fixture()) {
  const continuation = continuationFixture(caFixture({ memberRecords }).options);
  const { inventoryRecord, ...rest } = memberRecords;
  const inputs = { ...continuation.input };
  delete inputs.now;
  return { ...continuation, provision: { ...inputs, inventoryRecord, memberRecords: rest, clock: () => now } };
}

test("role preparation copies inputs and detects changes through separate digest maps", () => {
  const { prepareSignedIisRoleProvisioning } = require("./prepare-signed-iis-role-provisioning.cjs");
  const { provision } = roleFixture();
  const result = prepareSignedIisRoleProvisioning(provision);
  for (const [files, digests] of [[result.caFiles, result.caDigests], [result.memberFiles, result.memberDigests],
    [result.caAnchorFiles, result.caAnchorDigests]]) {
    for (const [name, bytes] of Object.entries(files)) assert.equal(hash(bytes), digests[name]);
  }
  // The anchor is the signed continuation admission bound to the trust bytes.
  // It is not a schema wrap of the member trust file.
  const anchor = JSON.parse(result.caAnchorFiles["ca-trust.json"]);
  const memberTrust = JSON.parse(provision.caTrustBytes);
  assert.equal(anchor.schema, "signed-iis-ca-trust-anchor-v1");
  assert.equal(anchor.approvalPublicKey, provision.approvalPublicKey);
  assert.deepEqual(anchor.admission, { receiptBase64: provision.admission.receiptBase64,
    signatureBase64: provision.admission.signatureBase64 });
  assert.equal(anchor.caTrustSha256, hash(provision.caTrustBytes));
  assert.deepEqual(JSON.parse(Buffer.from(anchor.caTrustBase64, "base64")), memberTrust);
  assert.equal(Object.hasOwn(anchor, "sourceReviewerPublicKey"), false);
  assert.notEqual(result.caAnchorDigests["ca-trust.json"], result.memberDigests["ca-trust.json"],
    "The anchor must differ from the member trust file so a co-located copy cannot forge independence");
  const caInventory = Buffer.from(result.caFiles["admitted-inventory.json"]);
  const memberInventory = Buffer.from(result.memberFiles["admitted-inventory.json"]);
  provision.inventoryRecord.bytes.fill(0);
  provision.caSourceReviewBytes.fill(0);
  assert.deepEqual(result.caFiles["admitted-inventory.json"], caInventory);
  assert.deepEqual(result.memberFiles["admitted-inventory.json"], memberInventory);
  assert.equal(hash(result.caFiles["source-review.json"]), result.caDigests["source-review.json"]);
  result.caFiles["admitted-inventory.json"][0] ^= 1;
  assert.notEqual(hash(result.caFiles["admitted-inventory.json"]), result.caDigests["admitted-inventory.json"]);
  assert.deepEqual(result.memberFiles["admitted-inventory.json"], memberInventory);
  assert.equal(hash(result.memberFiles["admitted-inventory.json"]), result.memberDigests["admitted-inventory.json"]);
});

test("role preparation enforces live clocks and admission bounds", () => {
  const { prepareSignedIisRoleProvisioning } = require("./prepare-signed-iis-role-provisioning.cjs");
  const { provision, permit, signed, encode } = roleFixture();
  const expiry = Date.parse("2026-12-04T03:00:00Z");
  let calls = 0;
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision, clock: () => ++calls === 1 ? now : expiry }),
    /expired during preparation/);
  assert.equal(calls, 2);
  for (const clock of [null, () => expiry, () => { throw new Error("clock unavailable"); }]) {
    assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision, clock }));
  }
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision, now }), /live clock/);
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision,
    admission: { ...provision.admission, extra: true } }));
  const trust = JSON.parse(provision.caTrustBytes);
  trust.padding = "";
  trust.padding = "x".repeat(16384 - encode(trust).length);
  const caTrustBytes = encode(trust);
  assert.equal(caTrustBytes.length, 16384);
  assert.ok(prepareSignedIisRoleProvisioning({ ...provision, caTrustBytes,
    admission: signed({ ...permit, caTrustSha256: hash(caTrustBytes) }) }));
  trust.padding += "x";
  const oversizedTrust = encode(trust);
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision,
    caTrustBytes: oversizedTrust, admission: signed({ ...permit, caTrustSha256: hash(oversizedTrust) }) }),
  /Bounded original IIS role bytes required/);
});

test("role preparation accepts only a bounded admitted inventory", () => {
  const { prepareSignedIisRoleProvisioning } = require("./prepare-signed-iis-role-provisioning.cjs");
  const inventory = JSON.parse(fixture().inventoryRecord.bytes);
  inventory.padding = "";
  inventory.padding = "x".repeat((16 << 20) - Buffer.byteLength(JSON.stringify(inventory)));
  const inventoryRecord = record(inventory);
  assert.equal(inventoryRecord.bytes.length, 16 << 20);
  const { provision } = roleFixture(fixture({ stagedMedia: { inventoryRecord } }));
  const result = prepareSignedIisRoleProvisioning(provision);
  assert.equal(result.memberFiles["admitted-inventory.json"].length, 16 << 20);
  const extra = Buffer.concat([inventoryRecord.bytes, Buffer.from(" ")]);
  assert.throws(() => prepareSignedIisRoleProvisioning({ ...provision, inventoryRecord: { bytes: extra, sha256: hash(extra) } }),
    /Exact admitted IIS inventory/);
});

test("the CA entry blocks before any role read or observation callback without the independent trust anchor", async () => {
  const filename = require.resolve("./run-signed-iis-ca-bridge.cjs");
  const actual = createRequire(filename);
  let reads = 0, observations = 0;
  const module = { exports: {} };
  const read = name => {
    if (name === "../../../scripts/certops-adcs-store-media-preflight") {
      return { measureRegularFile() { reads++; throw new Error("unexpected read"); } };
    }
    if (name === "./signed-iis-ca-observation.cjs") {
      return { createSignedIisCaObservation() { observations++; throw new Error("unexpected observation"); } };
    }
    return actual(name);
  };
  const run = argv => compileFunction(readFileSync(filename, "utf8") + "\nreturn run;",
    ["require", "module", "exports", "process"], { filename })(read, module, module.exports, { platform: "win32", argv });
  await assert.rejects(run(["node", filename]), /IIS continuation approval pin required/);
  assert.equal(reads, 0);
  assert.equal(observations, 0);
  // A supplied pin still stops before any role read when the anchor directory is absent.
  await assert.rejects(run(["node", filename, "a".repeat(64)]), { code: "ENOENT" });
  assert.equal(reads, 0);
  assert.equal(observations, 0);
});

test("the independent CA trust anchor is the continuation admission and is delivered outside the CA role", t => {
  const root = fs.mkdtempSync(path.join(tmpdir(), "tt-iis-ca-trust-anchor-"));
  t.after(() => {
    fs.rmSync(root, { recursive: true });
    assert.equal(fs.existsSync(root), false);
  });
  const real = fs.realpathSync(root);
  const trustDir = path.join(real, "ca-trust");
  const caDir = path.join(real, "ca");
  const memberDir = path.join(real, "continuation");
  const { prepareSignedIisRoleProvisioning, deliverSignedIisPreparedRoles } = require("./prepare-signed-iis-role-provisioning.cjs");
  const { provision } = roleFixture();
  const prepared = prepareSignedIisRoleProvisioning(provision);
  const placed = deliverSignedIisPreparedRoles(prepared, { member: memberDir, ca: caDir, trust: trustDir });
  assert.equal(placed.trust.toLowerCase(), trustDir.toLowerCase());
  assert.ok(fs.existsSync(path.join(trustDir, "ca-trust.json")));
  assert.equal(fs.existsSync(path.join(caDir, "ca-trust.json")), false);
  function loader(trustTarget, caTarget) {
    const filename = require.resolve("./run-signed-iis-ca-bridge.cjs");
    const source = readFileSync(filename, "utf8")
      .replace(/^const TRUST_ROOT = .+;$/m, "const TRUST_ROOT = " + JSON.stringify(trustTarget) + ";")
      .replace(/^const ROOT = .+;$/m, "const ROOT = " + JSON.stringify(caTarget) + ";");
    const module = { exports: {} };
    return compileFunction(source + "\nreturn loadIndependentCaTrust;", ["require", "module", "exports"], { filename })
      (createRequire(filename), module, module.exports);
  }
  const memberPin = provision.approvalSpkiSha256;
  const load = pin => loader(trustDir, caDir)(pin);
  const loaded = load(memberPin);
  assert.throws(() => load(), /IIS continuation approval pin required/);
  assert.throws(() => load("b".repeat(64)), /IIS approval key differs from its trusted pin/);
  assert.deepEqual(loaded, JSON.parse(provision.caTrustBytes));
  assert.throws(() => loader(caDir, caDir)(memberPin),
    /Independent IIS CA trust directory must differ from the CA role directory/);
  assert.throws(() => deliverSignedIisPreparedRoles(prepared, { member: memberDir, ca: caDir, trust: caDir }),
    /outside the CA role directory/);
  assert.throws(() => deliverSignedIisPreparedRoles(prepared, { member: memberDir, ca: caDir, trust: path.join(caDir, "nested-trust") }),
    /outside the CA role directory/);
  const anchorFile = path.join(trustDir, "ca-trust.json");
  const anchor = JSON.parse(fs.readFileSync(anchorFile, "utf8"));
  const write = value => fs.writeFileSync(anchorFile, JSON.stringify(value));
  write({ ...anchor, schema: "other" });
  assert.throws(() => load(memberPin), /scope differs/);
  write(anchor);
  const planted = path.join(caDir, "bridge-role.json");
  const originalRole = fs.readFileSync(planted);
  fs.writeFileSync(planted, Buffer.concat([originalRole, Buffer.from(loaded.sourceReviewerSpkiSha256)]));
  assert.throws(() => load(memberPin), /cannot supply the IIS trust pins/);
  fs.writeFileSync(planted, originalRole);
  const nested = path.join(caDir, "source");
  fs.mkdirSync(nested);
  fs.writeFileSync(path.join(nested, "note.json"), loaded.sourceReviewerSpkiSha256);
  assert.throws(() => load(memberPin), /cannot supply the IIS trust pins/);
  fs.rmSync(nested, { recursive: true });
  const trust = JSON.parse(Buffer.from(anchor.caTrustBase64, "base64"));
  trust.retentionSpkiSha256 = hash("substituted retention pin");
  const substituted = Buffer.from(JSON.stringify(trust));
  write({ ...anchor, caTrustSha256: hash(substituted), caTrustBase64: substituted.toString("base64") });
  assert.throws(() => load(memberPin), /differs from the continuation admission|Untrusted Store review/);
  write({ ...anchor, admission: { ...anchor.admission, signatureBase64: Buffer.alloc(64, 3).toString("base64") } });
  assert.throws(() => load(memberPin), /Untrusted Store review/);
  write(anchor);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const spki = hash(publicKey.export({ type: "spki", format: "der" }));
  const receiptBytes = Buffer.from(anchor.admission.receiptBase64, "base64");
  write({ ...anchor, approvalPublicKey: pem, admission: { receiptBase64: anchor.admission.receiptBase64,
    signatureBase64: sign(null, receiptBytes, privateKey).toString("base64") } });
  assert.throws(() => load(memberPin), /IIS approval key differs from its trusted pin/);
  const collided = { ...JSON.parse(provision.caTrustBytes), sourceReviewerPublicKey: pem, sourceReviewerSpkiSha256: spki };
  const collidedBytes = Buffer.from(JSON.stringify(collided));
  const permit = JSON.parse(receiptBytes);
  permit.caTrustSha256 = hash(collidedBytes);
  const receipt = Buffer.from(JSON.stringify(permit));
  write({ ...anchor, approvalPublicKey: pem, caTrustSha256: hash(collidedBytes), caTrustBase64: collidedBytes.toString("base64"),
    admission: { receiptBase64: receipt.toString("base64"), signatureBase64: sign(null, receipt, privateKey).toString("base64") } });
  assert.throws(() => load(spki), /independent of native roles/);
  write(anchor);
  assert.deepEqual(load(memberPin), JSON.parse(provision.caTrustBytes));
  fs.unlinkSync(anchorFile);
  assert.throws(() => load(memberPin), { code: "ENOENT" });
});

test("role file readers stop on the first failed read callback", () => {
  const { readIisContinuationFiles } = require("./prepare-signed-iis-continuation.cjs");
  const { loadSignedIisCaBridgeInputs } = require("./run-signed-iis-ca-bridge.cjs");
  for (const load of [readIisContinuationFiles, loadSignedIisCaBridgeInputs]) {
    let calls = 0;
    assert.throws(() => load(() => { calls++; throw new Error("synthetic role read failed"); }), /synthetic role read failed/);
    assert.equal(calls, 1);
  }
});

test("real local role readers reject hard links, changed roots and missing files", t => {
  const root = fs.mkdtempSync(path.join(tmpdir(), "tt-iis-role-reader-"));
  t.after(() => {
    fs.rmSync(root, { recursive: true });
    assert.equal(fs.existsSync(root), false);
  });
  const directory = path.join(fs.realpathSync(root), "role");
  fs.mkdirSync(directory);
  const { prepareSignedIisRoleProvisioning } = require("./prepare-signed-iis-role-provisioning.cjs");
  const { memberFiles } = prepareSignedIisRoleProvisioning(roleFixture().provision);
  for (const [name, bytes] of Object.entries(memberFiles)) fs.writeFileSync(path.join(directory, name), bytes, { flag: "wx" });
  function reader(script, constant, expression, target) {
    const filename = require.resolve(script);
    const source = readFileSync(filename, "utf8").replace(new RegExp("^const " + constant + " = .+;$", "m"),
      "const " + constant + " = " + JSON.stringify(target) + ";");
    const module = { exports: {} };
    return compileFunction(source + "\nreturn " + expression + ";", ["require", "module", "exports"], { filename })
      (createRequire(filename), module, module.exports);
  }
  const memberRead = reader("./prepare-signed-iis-continuation.cjs", "ROLE_ROOT", "loadIisContinuationFiles", directory);
  const caRead = reader("./run-signed-iis-ca-bridge.cjs", "ROOT", "read", directory);
  assert.equal(memberRead().memberRecords.inventoryRecord.sha256, hash(memberFiles["admitted-inventory.json"]));
  assert.equal(caRead("admitted-inventory.json", 16 << 20).sha256, hash(memberFiles["admitted-inventory.json"]));
  const inventoryPath = path.join(directory, "admitted-inventory.json");
  const extraLink = path.join(directory, "extra-link");
  fs.linkSync(inventoryPath, extraLink);
  assert.throws(memberRead, /Original IIS continuation role file required/);
  assert.throws(() => caRead("admitted-inventory.json", 16 << 20), /Original IIS CA role file required/);
  fs.unlinkSync(extraLink);
  const alias = path.join(root, "role-alias");
  fs.symlinkSync(directory, alias, process.platform === "win32" ? "junction" : "dir");
  const aliasMemberRead = reader("./prepare-signed-iis-continuation.cjs", "ROLE_ROOT", "loadIisContinuationFiles", alias);
  const aliasCaRead = reader("./run-signed-iis-ca-bridge.cjs", "ROOT", "read", alias);
  assert.throws(aliasMemberRead, /Original IIS continuation directory required/);
  assert.throws(() => aliasCaRead("admitted-inventory.json", 16 << 20), /Original IIS CA directory required/);
  const target = path.join(directory, "inventory-target");
  fs.renameSync(inventoryPath, target);
  try {
    try {
      fs.symlinkSync(target, inventoryPath, "file");
      assert.throws(memberRead, /Original IIS continuation role file required/);
      assert.throws(() => caRead("admitted-inventory.json", 16 << 20), /Original IIS CA role file required/);
      fs.unlinkSync(inventoryPath);
    } catch (error) {
      if (error.code !== "EPERM" && error.code !== "EACCES") throw error;
      t.diagnostic("File symlink test unavailable on this Windows account");
    }
  } finally {
    fs.renameSync(target, inventoryPath);
  }
  fs.unlinkSync(inventoryPath);
  assert.throws(memberRead, /ENOENT/);
  assert.throws(() => caRead("admitted-inventory.json", 16 << 20), /ENOENT/);
});

test("continuation binds independently signed configuration and CA roles to the original intake", async () => {
  const { readIisContinuationPermit, runSignedIisContinuation } = require("./prepare-signed-iis-continuation.cjs");
  const { options } = caFixture();
  const { input, permit, signed, config, encode, approvalSpkiSha256 } = continuationFixture(options);
  const { memberRecords, caAuditManifest } = input;
  const result = readIisContinuationPermit(input);
  assert.equal(result.admitted.qualificationPassed, false);
  assert.equal(result.caRole.source.receiverManifestSha256, memberRecords.manifestRecord.sha256);
  const { readOriginalIisCaRole } = require("./signed-iis-ca-observation.cjs");
  const reopened = readOriginalIisCaRole({ memberRecords, ...result.caRole }, now);
  assert.deepEqual(reopened, readOriginalIisCaRole(options, now));
  assert.notStrictEqual(result.caRole.auditManifest, caAuditManifest);
  assert.throws(() => readOriginalIisCaRole({ memberRecords, ...result.caRole,
    auditManifest: Buffer.from("substituted audit") }, now));
  for (const changed of [
    { approvalSpkiSha256: hash("different key") }, { configBytes: encode({ ...config, mediaStage: "C:\\other" }) },
    { admission: signed({ ...permit, memberIntakeSha256: hash("other intake") }) },
    { admission: signed({ ...permit, nativeRoleSha256: hash("other role") }) }, { now: Date.parse(permit.expiresAt) },
  ]) assert.throws(() => readIisContinuationPermit({ ...input, ...changed }));
  const duplicate = encode({ ...config, plan: { ...config.plan, controlTls: config.plan.tls } });
  assert.throws(() => readIisContinuationPermit({ ...input, configBytes: duplicate,
    admission: signed({ ...permit, configSha256: hash(duplicate) }) }), /independent control binding/);
  const shared = caFixture({ editSource: { cutSignerSpkiSha256: approvalSpkiSha256 } }).options;
  readOriginalIisCaRole(shared, now);
  const sharedReview = encode(shared.sourceReview), sharedTrust = encode(shared.trust);
  assert.throws(() => readIisContinuationPermit({ ...input, caSourceReviewBytes: sharedReview, caTrustBytes: sharedTrust,
    admission: signed({ ...permit, caSourceReviewSha256: hash(sharedReview), caTrustSha256: hash(sharedTrust) }) }),
  /independent of the CA cut signer/);
  await assert.rejects(runSignedIisContinuation({ ...input, signal: AbortSignal.abort() }));
});

test("the IIS role uses the stock audit protocol with one session and original request events", async () => {
  const { options, child, state, request, create } = caFixture();
  const port = create(options);
  const ready = await port.start();
  assert.equal(ready.scope, "signed-iis-ca-observation-ready-v1");
  assert.equal(ready.nativeAdmission, false);
  const [original] = state.startOptions;
  assert.equal(original.scriptPath, "C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\ca\\Read-NativeCaContinuousAuditCut.ps1");
  assert.equal(original.manifestSha256, hash(options.auditManifest));
  const first = await port.read(request(1));
  const second = await port.read(request(2, "4".repeat(64)));
  assert.deepEqual([first.bytes, second.bytes], state.rawResponses);
  assert.equal(JSON.parse(first.bytes).records[0].eventId, 4886);
  assert.deepEqual(state.nativeRequest.map(({ sequence, afterRecordId }) => [sequence, afterRecordId]), [[1, "100"], [2, "101"]]);
  assert.equal(await port.stop(), "CERTOPS_SIGNED_IIS_CA_OBSERVATION_STOPPED");
  assert.equal(state.releases, 1);
  assert.equal(child.killed, true);
  assert.equal(port.signal.aborted, true);
});

test("IIS refuses a foreign original source, cut key, endpoint or token without opening the reader", async () => {
  for (const edit of [
    { editSource: { scope: "protected-native-ca-audit-cut-v1" } },
    { editSource: { receiverManifestSha256: hash("different receiver") } },
    { editSource: { cutSignerSpkiSha256: hash("fixture calibration pin") } },
    { editAudit: { caVmId: "10000000-0000-4000-8000-000000000000" } },
    { editAudit: { readerSid: "S-1-5-21-1-2-3-1000" } },
    { editAudit: { creationFileTime: "134401703132510623" } },
  ]) {
    const { options, state, create } = caFixture(edit);
    assert.throws(() => create(options));
    assert.equal(state.startOptions.length, 0);
  }
  for (const changed of [{ endpointName: "TokenTimerStoreCalibrationCa" }, { languageMode: "FullLanguage" },
    { authenticationType: "Negotiate" }, { effectiveSid: "S-1-5-18" }, { administrativeGroups: true },
    { roleModuleSha256: hash("different module") }]) {
    const { options, state, create } = caFixture();
    state.session = { ...state.session, ...changed };
    await assert.rejects(create(options).start(), /Exact original non-administrative IIS JEA session/);
    assert.equal(state.startOptions.length, 0);
  }
});

test("IIS aborts the same reader when its session, cursor or audit continuity is lost", async () => {
  for (const kind of ["runspace", "sequence", "audit", "exit"]) {
    const { options, child, state, request, create } = caFixture({ eventId: kind === "audit" ? 4896 : 4886 });
    const port = create(options);
    await port.start();
    if (kind === "runspace") state.session.runspaceId = "10000000-0000-4000-8000-000000000004";
    if (kind === "exit") { child.exitCode = 0; child.emit("exit"); assert.ok(port.signal.aborted); }
    await assert.rejects(port.read(request(kind === "sequence" ? 2 : 1)));
    assert.equal(state.releases, 1);
    assert.equal(port.signal.aborted, true);
    if (kind !== "exit") assert.equal(child.killed, true);
  }
});

test("CA admission refuses missing, substituted, stale and incomplete original IIS readbacks", () => {
  for (const edit of [
    { editPlan: { memberMachineSidSha256: hash("foreign member SID") } },
    { editPlan: { receiverWorkflowCommit: "d".repeat(40) } },
    { editPlan: { files: { "launcher-policy.json": hash("policy only") } } },
    { editReceipt: { cleanupVerified: false } },
    { editReceipt: { serviceAbsentAfter: false } },
    { editReceipt: { liveStagedReadbackBase64: undefined } },
    { editReceipt: { liveStagedReadbackSha256: hash("foreign bytes") } },
    { editStaged: { packageSha256: hash("foreign signed package") } },
    { editStaged: { installedFilesSha256: hash("foreign installed selection") } },
    { editStaged: { observerCollectorPeSha256: hash("foreign collector") } },
    { editStaged: { qualificationPassed: true } },
  ]) assert.throws(() => verifySignedIisIntakeForCa(fixture(edit), now));
  const records = fixture();
  assert.throws(() => verifySignedIisIntakeForCa({ ...records, inventoryRecord: undefined }, now), /Exact admitted IIS inventory/);
  assert.throws(() => verifySignedIisIntakeForCa({ ...records, inventoryRecord: record({ changed: true }) }, now),
    /Exact admitted IIS inventory/);
  assert.throws(() => verifySignedIisIntakeForCa({ ...records, memberIntake: { ...records.memberIntake, sha256: hash("other") } }, now),
    /Exact approved IIS intake record/);
  assert.throws(() => verifySignedIisIntakeForCa(records, Date.parse("2026-12-04T03:15:00Z")), /original live IIS collector/);
  assert.throws(() => verifySignedIisIntakeForCa(records, Date.parse("2026-12-04T04:00:00Z")), /member lease is inactive/);
});
