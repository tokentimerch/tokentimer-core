"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const test = require("node:test");
const { openSignedIisPhaseReaders, openIisContinuationPhaseReaders } =
  require("./open-signed-iis-phase-readers.cjs");
const { createSignedIisAcceptanceDriver, publishSignedIisAcceptance } =
  require("./signed-iis-acceptance-driver.cjs");
const { iisNativeQualificationStatus } = require("./run-signed-iis-native-bridge.cjs");

const digest = n => n.repeat(64);

function binding() {
  return {
    archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + 60000,
  };
}

function custody() {
  return { publicKey: "custody-" + Math.random(), signal: new AbortController().signal, writeAndFlush() {}, readBack() {} };
}

function hold(children, source) {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000000000)"], { stdio: "ignore", windowsHide: true });
  children.push(child);
  const lifetime = new AbortController();
  child.once("close", () => lifetime.abort(new Error("reader stopped")));
  const mark = { cng: "1", etw: "2", security: "3" }[source];
  return {
    child,
    reader: {
      lifetimeId: mark.repeat(32), baselineSha256: mark.repeat(64), key: "reader-" + source, signal: lifetime.signal,
      async read() { return { source }; }, verifyEvidence() { return source; },
    },
  };
}

function qualifiedSnapshots() {
  const bindingFor = (selector, thumb) => ({ countAtPort: 1, siteBindingCount: 1, selector, sslFlags: 1,
    store: "My", iisThumbprint: thumb, httpSysThumbprint: thumb });
  const tls = (fingerprint, name, applicationSha256 = digest("9")) => ({ peerFingerprintSha256: fingerprint,
    ownedIisContent: true, applicationSha256, verifiedServername: name });
  const consented = "certops-adcs-aaaaaaaaaa-rsa2048.example.test";
  const witness = "certops-adcs-bbbbbbbbbb-rsa2048.example.test";
  const snap = (fingerprint, thumb) => ({ scope: "windows-iis-admitted-media-readback-v1", hostPid: 31, workerPid: 32,
    hostFileTime: "0000000000000010", workerFileTime: "0000000000000011", packageSha256: digest("a"),
    binding: bindingFor("*:41443:" + consented, thumb), tls: tls(fingerprint, consented),
    control: { binding: bindingFor("*:42443:" + witness, "B".repeat(40)), tls: tls(digest("2"), witness, digest("8")) } });
  const before = snap(digest("1"), "A".repeat(40));
  const after = snap(digest("3"), "C".repeat(40));
  after.control = structuredClone(before.control);
  return { scope: "signed-iis-recovery-snapshots-v1", before, after };
}

test("phase reader release observes the spawned process exit", async (t) => {
  const children = [];
  t.after(() => {
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill();
  });
  const checkpoint = {
    openPhaseCustody: () => custody(),
    startPhaseReader: ({ source }) => hold(children, source),
  };
  const open = openIisContinuationPhaseReaders(checkpoint);
  const phase = await open({ phase: "before", binding: binding(), signal: new AbortController().signal });
  assert.deepEqual(Object.keys(phase.readers).sort(), ["cng", "etw", "security"]);
  const observed = await phase.release();
  assert.equal(observed.length, 3);
  for (const exit of observed) assert.ok(Number.isInteger(exit.code) || typeof exit.signal === "string");
  for (const child of children) assert.ok(child.exitCode !== null || typeof child.signalCode === "string");
  assert.equal(await phase.release(), observed);
});

test("an unspawned phase reader fails open and stops readers already started", async (t) => {
  const children = [];
  t.after(() => {
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill();
  });
  await assert.rejects(() => openSignedIisPhaseReaders({
    phase: "after", binding: binding(), signal: new AbortController().signal, custody: custody(),
    startReader: ({ source }) => source === "cng" ? hold(children, source) : { child: { pid: 1, spawnfile: "missing.exe" } },
  }), /IIS phase reader was not spawned/);
  assert.equal(children.length, 1);
  assert.ok(children[0].exitCode !== null || typeof children[0].signalCode === "string");
});

test("a timeout is not an observed phase reader stop", async (t) => {
  const children = [];
  t.after(() => {
    for (const child of children) if (child.exitCode === null && child.signalCode === null) child.kill();
  });
  const hung = hold(children, "cng");
  const originalKill = hung.child.kill.bind(hung.child);
  hung.child.kill = () => true;
  t.after(() => originalKill());
  const phase = await openSignedIisPhaseReaders({
    phase: "before", binding: binding(), signal: new AbortController().signal, custody: custody(),
    startReader: ({ source }) => source === "cng" ? hung : hold(children, source),
  });
  await assert.rejects(() => phase.release({ signal: AbortSignal.timeout(200) }), () => {
    assert.equal(hung.child.exitCode, null);
    assert.equal(hung.child.signalCode, null);
    return true;
  });
});

test("qualification is published only from the required observations", () => {
  const joined = qualifiedSnapshots();
  const qualified = publishSignedIisAcceptance({ ...joined, cleanupVerified: true, qualificationStatus: "not-qualified", status: "passed" });
  assert.equal(qualified.qualificationStatus, "qualified");
  assert.equal(qualified.status, "qualified");
  assert.equal(qualified.administrativeSuccess, true);
  assert.equal(qualified.qualificationStatus, iisNativeQualificationStatus(joined, true));
  const unfinished = publishSignedIisAcceptance({ ...joined, cleanupVerified: false, qualificationStatus: "qualified",
    status: "passed", administrativeSuccess: true });
  assert.equal(unfinished.qualificationStatus, "not-qualified");
  assert.equal(unfinished.status, "not-qualified");
  assert.equal(unfinished.administrativeSuccess, false);
  const forged = publishSignedIisAcceptance({
    scope: "signed-iis-protected-native-bridge-v1", recovery: joined, cleanupVerified: true,
    qualificationStatus: "qualified", status: "passed", administrativeSuccess: true,
    before: {}, after: {},
  });
  assert.equal(forged.qualificationStatus, "qualified");
  const unsigned = qualifiedSnapshots();
  unsigned.after.packageSha256 = digest("f");
  const denied = publishSignedIisAcceptance({ recovery: unsigned, cleanupVerified: true, qualificationStatus: "qualified",
    status: "passed", administrativeSuccess: true });
  assert.equal(denied.qualificationStatus, "not-qualified");
  assert.equal(denied.administrativeSuccess, false);
  assert.notEqual(denied.status, "passed");
});

test("the acceptance driver follows the signed journey and cleanup cannot grant qualification", async () => {
  const calls = [];
  const leaf = "a".repeat(64);
  const port = {
    async signedInstall() { calls.push("signedInstall"); },
    async issue() { calls.push("issue"); },
    async readServiceIdentity() { calls.push("readServiceIdentity"); return { hostPid: 4 }; },
    async prepareRenewal() { calls.push("prepareRenewal"); },
    async renew() { calls.push("renew"); },
    async updateConsentedSni() { calls.push("updateConsentedSni"); },
    async readRecoveredEndpoint() {
      calls.push("readRecoveredEndpoint");
      return { original: { hostPid: 5 }, tls: { expectedFingerprint: "b".repeat(64), trustPem: "pem" } };
    },
    async cleanup() { calls.push("cleanup"); return { verified: true }; },
  };
  const legacy = { prepareBaseline() {}, startBaseline() {}, prepareRecovery() {}, recover() {}, cleanup() {} };
  assert.equal(createSignedIisAcceptanceDriver(legacy), legacy);
  const driver = createSignedIisAcceptanceDriver(port);
  const before = { tls: { peerFingerprintSha256: leaf } };
  await driver.prepareBaseline({});
  assert.deepEqual(await driver.startBaseline({}), { hostPid: 4 });
  await driver.prepareRecovery({ before });
  await driver.recover({ before });
  await driver.cleanup({});
  assert.deepEqual(calls, ["signedInstall", "issue", "readServiceIdentity", "prepareRenewal", "renew",
    "updateConsentedSni", "readRecoveredEndpoint", "cleanup"]);
  port.readRecoveredEndpoint = async () => ({ original: { hostPid: 5 }, tls: { expectedFingerprint: leaf, trustPem: "pem" } });
  await assert.rejects(() => driver.recover({ before }), /consented IIS leaf did not change/);
  port.cleanup = async () => ({ verified: true, qualificationStatus: "qualified" });
  await assert.rejects(() => driver.cleanup({}), /Cleanup cannot grant IIS qualification/);
  port.cleanup = async () => ({ verified: true, status: "passed" });
  await assert.rejects(() => driver.cleanup({}), /Cleanup cannot grant IIS qualification/);
  port.cleanup = async () => ({ verified: true, administrativeSuccess: true });
  await assert.rejects(() => driver.cleanup({}), /Cleanup cannot grant IIS qualification/);
  port.cleanup = async () => ({ verified: false });
  await assert.rejects(() => driver.cleanup({}), /IIS cleanup was not verified/);
});
