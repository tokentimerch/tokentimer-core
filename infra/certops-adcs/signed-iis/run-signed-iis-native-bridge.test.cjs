"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash, generateKeyPairSync } = require("node:crypto");
const path = require("node:path");
const test = require("node:test");
const { validateIisCaCut, validateIisCaEndpoint } = require("./signed-iis-ca-bridge.cjs");
const { buildSignedIisCollectorSelection, verifyIisSnapshotContinuity, verifyIisPhaseResources, runSignedIisNativeBridge,
  releaseIisPhase, iisNativeQualificationStatus } =
  require("./run-signed-iis-native-bridge.cjs");

const digest = n => n.repeat(64);
const hash = data => createHash("sha256").update(data).digest("hex");
const audit = {
  lifetimeId: "a".repeat(32), pid: 17, creationFileTime: "134401703132510624",
  logCreationUtcTicks: "639015938050000000", fileIdentitySha256: digest("b"),
};
const request = { audit, nonce: digest("c"), sequence: 3, afterRecordId: "100" };
const native = {
  scope: "native-ca-audit-cut-response-v1", lifetimeId: audit.lifetimeId, sequence: request.sequence,
  nonce: request.nonce, afterRecordId: "100", throughRecordId: "102", oldestRecordId: "3",
  logCreationUtcTicks: audit.logCreationUtcTicks, originalPid: audit.pid, originalCreationFileTime: audit.creationFileTime,
  fileIdentitySha256: audit.fileIdentitySha256, auditMask: 3, filter: 127,
  records: [{ eventId: 4886, recordId: "101" }, { eventId: 4887, recordId: "102" }], nativeAdmission: false,
};
const wire = value => ({ bytesBase64: Buffer.from(JSON.stringify(value)).toString("base64"), throughRecordId: value.throughRecordId });

test("IIS reads the original contiguous CA window, including real issuance event types", () => {
  assert.deepEqual(JSON.parse(validateIisCaCut(wire(native), request)), native);
  const idle = { ...native, throughRecordId: "100", records: [] };
  assert.deepEqual(JSON.parse(validateIisCaCut(wire(idle), request)), idle);
  for (const change of [
    { originalPid: 18 }, { originalCreationFileTime: "134401703132510625" }, { fileIdentitySha256: digest("e") },
    { logCreationUtcTicks: "639015938050000001" }, { nativeAdmission: true }, { nonce: digest("d") },
    { oldestRecordId: "101" }, { throughRecordId: "99" }, { afterRecordId: "101" }, { sequence: 1 },
    { records: [native.records[1]] }, { records: native.records.toReversed() },
    { records: [{ ...native.records[0], eventId: 1102 }, native.records[1]] },
  ]) assert.throws(() => validateIisCaCut(wire({ ...native, ...change }), request));
  assert.throws(() => validateIisCaCut({ ...wire(native), throughRecordId: "101" }, request));
  assert.throws(() => validateIisCaCut({ ...wire(native), bytesBase64: wire(native).bytesBase64 + " " }, request));
});

test("the bridge refuses JEA endpoint substitution or reconnect", () => {
  const role = { endpointName: "TokenTimerSignedIisCa-420-1", caVmId: "a0000000-0000-4000-8000-000000000001",
    memberSid: "S-1-5-21-1-2-3-1006", source: { roleModuleSha256: digest("d") } };
  const endpoint = { runspaceId: "10000000-0000-4000-8000-000000000001", endpointName: role.endpointName,
    caVmId: role.caVmId, roleModuleSha256: role.source.roleModuleSha256, authenticationType: "Kerberos", languageMode: "NoLanguage",
    primarySid: role.memberSid, effectiveSid: role.memberSid, callerSid: role.memberSid, administrativeGroups: false };
  assert.equal(validateIisCaEndpoint({ endpoint, payload: 42 }, role), 42);
  for (const change of [
    { endpointName: "Microsoft.PowerShell" }, { authenticationType: "Negotiate" }, { languageMode: "FullLanguage" },
    { primarySid: "S-1-5-18" }, { effectiveSid: "S-1-5-18" }, { callerSid: "S-1-5-18" }, { administrativeGroups: true },
    { caVmId: "b0000000-0000-4000-8000-000000000001" }, { roleModuleSha256: digest("c") },
    { runspaceId: "20000000-0000-4000-8000-000000000001" },
  ]) assert.throws(() => validateIisCaEndpoint({ endpoint: { ...endpoint, ...change } }, role, endpoint.runspaceId));
});

test("the real collector selection requires exact admitted IIS media and carries all source baselines", () => {
  const { publicKey } = generateKeyPairSync("ed25519");
  const reviewerPublicKey = publicKey.export({ format: "pem", type: "spki" });
  const archiveSha256 = digest("a"), collectorSha256 = digest("b");
  const inputs = {
    admitted: { packageSha256: archiveSha256, observerCollectorPeSha256: collectorSha256 },
    intake: { version: "0.21.0-rc.2" }, observerCollector: {
      mediaSourceCommit: "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21", publisherLeafSha256: digest("f") },
    mediaStage: "C:\\protected\\media", binding: { archiveSha256, collectorSha256, observationRunId: "a".repeat(32) },
    readers: Object.fromEntries(["ca", "cng", "etw", "security"].map((source, index) => [source, { baselineSha256: digest(String(index)) }])),
    reviewerPublicKey,
  };
  const selection = buildSignedIisCollectorSelection(inputs);
  assert.equal(selection.cms, "C:\\protected\\media\\tokentimer-agent-0.21.0-rc.2-windows-amd64.inventory.json.p7");
  assert.equal(selection.archive, "C:\\protected\\media\\tokentimer-agent-0.21.0-rc.2-windows-amd64.tgz");
  assert.equal(selection.preparedOrigin, "https://10.64.0.6");
  assert.equal(selection.collector.reviewerSpkiSha256, hash(publicKey.export({ format: "der", type: "spki" })));
  assert.deepEqual(Object.keys(selection.collector.sourceBaselines), ["ca", "cng", "etw", "security"]);
  assert.throws(() => buildSignedIisCollectorSelection({ ...inputs, intake: { version: "0.21.0" } }));
  assert.throws(() => buildSignedIisCollectorSelection({ ...inputs, binding: { ...inputs.binding, collectorSha256: digest("c") } }));
});

test("both IIS snapshots must match bracketed checkpoints across fresh SCM lifetimes and one advancing CA cursor", () => {
  const before = { hostPid: 31, hostFileTime: "0000000000000010", workerFileTime: "0000000000000011" };
  const after = { hostPid: 31, hostFileTime: "0000000000000012" };
  const pair = { before, after };
  const checkpoint = (snapshot, sequence, throughRecordId) => ({
    host: { pid: snapshot.hostPid, createdFileTime: snapshot.hostFileTime }, cut: { sequence, throughRecordId },
  });
  const cuts = [checkpoint(before, 1, "100"), checkpoint(before, 2, "101"),
    checkpoint(after, 5, "101"), checkpoint(after, 6, "106")];
  verifyIisSnapshotContinuity(pair, ...cuts);
  for (const [index, change] of [
    [0, checkpoint(after, 1, "100")], [1, checkpoint(before, 1, "100")],
    [2, checkpoint(after, 2, "101")], [2, checkpoint(after, 5, "100")], [3, checkpoint(after, 7, "100")],
  ]) assert.throws(() => verifyIisSnapshotContinuity(pair, ...cuts.with(index, change)));
  assert.throws(() => verifyIisSnapshotContinuity({ before, after: before }, ...cuts.slice(0, 2),
    checkpoint(before, 5, "101"), checkpoint(before, 6, "106")), /fresh SCM lifetime/);
});

test("each IIS phase requires a fresh live custody role with the independently pinned key", () => {
  const { publicKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ format: "pem", type: "spki" });
  const pin = hash(publicKey.export({ format: "der", type: "spki" }));
  const custody = { publicKey: pem, signal: new AbortController().signal, writeAndFlush() {}, readBack() {} };
  const native = { readers: { cng: {}, etw: {}, security: {} }, custody, release() {} };
  verifyIisPhaseResources(native, pin);
  assert.throws(() => verifyIisPhaseResources(native, digest("f")), /custody signer differs/);
  assert.throws(() => verifyIisPhaseResources(native, pin, custody), /fresh phase custody/);
  assert.throws(() => verifyIisPhaseResources({ ...native, custody: { ...custody } }, pin, custody), /fresh phase custody/);
  assert.throws(() => verifyIisPhaseResources({ ...native, custody: { ...custody, signal: AbortSignal.abort() } }, pin));
  assert.throws(() => verifyIisPhaseResources({ ...native, readers: { cng: {}, etw: {} } }, pin));
  verifyIisPhaseResources({ ...native, custody: { ...custody, signal: new AbortController().signal } }, pin, custody);
});

test("phase cleanup retains both failures and always releases native resources", async () => {
  const calls = [];
  const collectorError = new Error("collector did not close");
  const nativeError = new Error("native roles did not release");
  const running = { async close() { calls.push("collector"); throw collectorError; } };
  const phase = { async release() { calls.push("native"); throw nativeError; } };
  await assert.rejects(releaseIisPhase(running, phase), error =>
    error instanceof AggregateError && error.errors[0] === collectorError && error.errors[1] === nativeError);
  assert.deepEqual(calls, ["collector", "native"]);
  await assert.rejects(releaseIisPhase({ async close() {} }, phase), error => error === nativeError);
});

function qualifiedSnapshots() {
  const binding = (selector, thumb) => ({ countAtPort: 1, siteBindingCount: 1, selector, sslFlags: 1,
    store: "My", iisThumbprint: thumb, httpSysThumbprint: thumb });
  const tls = (fingerprint, name, applicationSha256 = digest("9")) => ({ peerFingerprintSha256: fingerprint,
    ownedIisContent: true, applicationSha256, verifiedServername: name });
  const consented = "certops-adcs-aaaaaaaaaa-rsa2048.example.test";
  const witness = "certops-adcs-bbbbbbbbbb-rsa2048.example.test";
  const snap = (fingerprint, thumb) => ({ scope: "windows-iis-admitted-media-readback-v1", hostPid: 31, workerPid: 32,
    hostFileTime: "0000000000000010", workerFileTime: "0000000000000011", packageSha256: digest("a"),
    binding: binding("*:41443:" + consented, thumb), tls: tls(fingerprint, consented),
    control: { binding: binding("*:42443:" + witness, "B".repeat(40)), tls: tls(digest("2"), witness, digest("8")) } });
  const before = snap(digest("1"), "A".repeat(40));
  const after = snap(digest("3"), "C".repeat(40));
  after.control = structuredClone(before.control);
  return { scope: "signed-iis-recovery-snapshots-v1", before, after };
}

test("qualification status is the observation verdict and a failure stays not-qualified", () => {
  const joined = qualifiedSnapshots();
  assert.equal(iisNativeQualificationStatus(joined, true), "qualified");
  assert.equal(iisNativeQualificationStatus(joined, false), "not-qualified");
  assert.equal(iisNativeQualificationStatus(joined, undefined), "not-qualified");
  const missing = qualifiedSnapshots();
  delete missing.after.tls;
  assert.equal(iisNativeQualificationStatus(missing, true), "not-qualified");
  const unserved = qualifiedSnapshots();
  unserved.after.tls = { ...unserved.after.tls, ownedIisContent: false };
  assert.equal(iisNativeQualificationStatus(unserved, true), "not-qualified");
  const sameLeaf = qualifiedSnapshots();
  sameLeaf.after.tls = { ...sameLeaf.before.tls };
  sameLeaf.after.binding = structuredClone(sameLeaf.before.binding);
  assert.equal(iisNativeQualificationStatus(sameLeaf, true), "not-qualified");
  const movedWitness = qualifiedSnapshots();
  movedWitness.after.control = { ...movedWitness.after.control, binding: { ...movedWitness.after.control.binding, selector: "*:42444:other.example.test" } };
  assert.equal(iisNativeQualificationStatus(movedWitness, true), "not-qualified");
  const unsigned = qualifiedSnapshots();
  unsigned.after.packageSha256 = digest("f");
  assert.equal(iisNativeQualificationStatus(unsigned, true), "not-qualified");
});

test("the protected entry refuses an aborted lease without invoking any owner action", async () => {
  const reason = new Error("test lease already revoked");
  const owned = new Proxy({}, { get() { assert.fail("must not reach the recovery owner"); } });
  await assert.rejects(runSignedIisNativeBridge({ signal: AbortSignal.abort(reason), owned }),
    process.platform === "win32" && process.arch === "x64" ? reason : assert.AssertionError);
});

test("the fixed client and restricted CA module parse without contacting a CA", { skip: process.platform !== "win32" }, () => {
  for (const [name, shell] of [["Invoke-SignedIisCaBridge.ps1", "pwsh.exe"], ["SignedIisCaObservationServer.psm1", "powershell.exe"]]) {
    const script = "$tokens=$null;$errors=$null;[void][Management.Automation.Language.Parser]::ParseFile(" +
      "$env:TT_IIS_PARSE,[ref]$tokens,[ref]$errors);if($errors.Count){$errors | Out-String | Write-Error;exit 1}";
    const result = spawnSync(shell, ["-NoProfile", "-NonInteractive", "-Command", script],
      { env: { ...process.env, TT_IIS_PARSE: path.join(__dirname, name) }, encoding: "utf8", timeout: 15000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
  }
});
