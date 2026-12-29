"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { X509Certificate } = require("node:crypto");
const { createHash } = require("node:crypto");
const { storeOnlyPowerShellError, inspectStoreOnlyCertificate, inspectPendingStoreRequest, observeStoreOnlyPredecessor, installStoreOnlyCertificate } = require("./store-only");
const { storeSnapshotTargetError } = require("../adcs-windows-iis");

const certificatePem = fs.readFileSync(path.join(__dirname, "../verify/fixtures/selfsigned.crt.pem"), "utf8");
const cert = new X509Certificate(certificatePem);
const containerName = "tokentimer-enr-11111111-1111-1111-1111-111111111111";
const now = (Date.parse(cert.validFrom) + Date.parse(cert.validTo)) / 2;
function facts() {
  return { present: true, fingerprintSha256: cert.fingerprint256.replace(/:/g, "").toLowerCase(),
    thumbprint: cert.fingerprint.replace(/:/g, ""), hasPrivateKey: true,
    machineKey: true, nonExportable: true, containerMatches: true, keyPossessionVerified: true,
    notBefore: cert.validFrom, notAfter: cert.validTo, serialNumber: cert.serialNumber };
}
function exec(response, error = null) {
  return (file, args, options, cb) => {
    assert.equal(file, "powershell.exe");
    assert.equal(args[2], "-Command");
    assert.match(args[3], new RegExp(`-Container '${containerName}'`));
    assert.equal(options.windowsHide, true);
    cb(error, typeof response === "string" ? response : JSON.stringify(response), "");
    return {};
  };
}
function inspect(response, error) {
  return inspectStoreOnlyCertificate({ certificatePem, containerName, now, execFileImpl: exec(response, error) });
}

test("store jobs require a successful FullLanguage probe without exposing command output", async () => {
  for (const [stdout, error] of [["FullLanguage\r\n"], ["ConstrainedLanguage"], ["RestrictedLanguage"],
    ["NoLanguage"], [""], ["unexpected secret"], ["FullLanguage", new Error("secret")]]) {
    const calls = [];
    const message = await storeOnlyPowerShellError({ execFileImpl(file, args, options, done) {
      calls.push(file);
      assert.deepEqual(args.slice(0, 3), ["-NoProfile", "-NonInteractive", "-Command"]);
      assert.match(args[3], /\$PSModuleAutoLoadingPreference = 'None'/);
      assert.match(args[3], /\$ExecutionContext\.SessionState\.LanguageMode$/);
      assert.ok(!Object.keys(options.env).some(key => key.toLowerCase() === "psmodulepath"));
      done(error, stdout, "secret");
    } });
    assert.deepEqual(calls, ["powershell.exe"]);
    if (stdout === "FullLanguage\r\n" && !error) assert.equal(message, null);
    else {
      assert.match(message, /FullLanguage PowerShell/);
      assert.doesNotMatch(message, /secret/);
    }
  }
});

test("native store proof requires the exact certificate and protected machine key", async () => {
  assert.equal((await inspect(facts())).status, "complete");
  for (const [field, value] of [["fingerprintSha256", "f".repeat(64)], ["thumbprint", "bad"], ["hasPrivateKey", false],
    ["machineKey", false], ["nonExportable", false], ["containerMatches", false], ["keyPossessionVerified", false], ["notAfter", "invalid"], ["serialNumber", ""]]) {
    assert.equal((await inspect({ ...facts(), [field]: value })).status, "error", field);
  }
});

test("absent is distinct from unreadable or malformed store state", async () => {
  assert.equal((await inspect({ present: false })).status, "absent");
  assert.equal((await inspect("not-json")).status, "error");
  assert.equal((await inspect({})).status, "error");
  assert.equal((await inspect("", Object.assign(new Error("unavailable"), { code: 1 }))).status, "error");
});

test("invalid input is refused without invoking native commands", async () => {
  let calls = 0;
  const execFileImpl = () => { calls++; };
  assert.equal((await inspectStoreOnlyCertificate({ certificatePem, containerName: "foreign", execFileImpl })).status, "error");
  assert.equal((await inspectStoreOnlyCertificate({ certificatePem: "broken", containerName, execFileImpl })).status, "error");
  assert.equal(calls, 0);
});

test("pending request observation binds the issued leaf to the journaled CSR key without authorizing acceptance", async () => {
  const csrSpkiSha256 = createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("hex");
  let assertions = 0;
  const receipt = { containerName, jobId: "original-job", certificateId: "certificate", status: "generated",
    acceptedThumbprint: null, acceptedStore: null, acceptedAt: null, issuedAt: "2026-01-01T00:00:00.000Z" };
  const options = { certificatePem, containerName, csrSpkiSha256, stateDir: "state", originalJobId: receipt.jobId,
    certificateId: receipt.certificateId, readReceiptImpl: () => ({ ...receipt }),
    assertHeld: () => { assertions++; }, execFileImpl: exec({ matchingRequests: 1, verified: true }) };
  assert.deepEqual(await inspectPendingStoreRequest(options), { status: "observed", matchingRequests: 1, keyMatches: true, safeToAccept: false });
  assert.equal(assertions, 4);
  for (const response of [{ matchingRequests: 2, verified: true }, { matchingRequests: 0, verified: true }, {}, "not-json"]) {
    assert.deepEqual(await inspectPendingStoreRequest({ ...options, execFileImpl: exec(response) }), { status: "unavailable", safeToAccept: false });
  }
  assert.deepEqual(await inspectPendingStoreRequest({ ...options, execFileImpl: exec({ matchingRequests: 0, verified: false }) }),
    { status: "observed", matchingRequests: 0, keyMatches: false, safeToAccept: false });
});

test("pending request inspection refuses a foreign CSR key or lost authority", async () => {
  const csrSpkiSha256 = createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("hex");
  let calls = 0;
  const execFileImpl = (...args) => { calls++; return exec({ matchingRequests: 1, verified: true })(...args); };
  const receipt = { containerName, jobId: "original-job", certificateId: "certificate", status: "generated",
    acceptedThumbprint: null, acceptedStore: null, acceptedAt: null, issuedAt: "2026-01-01T00:00:00.000Z" };
  const options = { certificatePem, containerName, csrSpkiSha256, stateDir: "state", originalJobId: receipt.jobId,
    certificateId: receipt.certificateId, readReceiptImpl: () => ({ ...receipt }), assertHeld() {}, execFileImpl };
  assert.deepEqual(await inspectPendingStoreRequest({ ...options, csrSpkiSha256: "0".repeat(64) }), { status: "unavailable", safeToAccept: false });
  assert.equal(calls, 0);
  let assertions = 0;
  assert.deepEqual(await inspectPendingStoreRequest({ ...options, assertHeld() { if (++assertions === 3) throw new Error("lost"); } }),
    { status: "unavailable", safeToAccept: false });
  assert.equal(calls, 1);
  const controller = new AbortController(); controller.abort();
  assert.deepEqual(await inspectPendingStoreRequest({ ...options, signal: controller.signal }), { status: "unavailable", safeToAccept: false });
  assert.equal(calls, 1);
});

test("pending request observation rejects missing, foreign, accepted or changing ownership receipts", async () => {
  const csrSpkiSha256 = createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("hex");
  const receipt = { containerName, jobId: "original-job", certificateId: "certificate", status: "generated",
    acceptedThumbprint: null, acceptedStore: null, acceptedAt: null, issuedAt: "2026-01-01T00:00:00.000Z" };
  let calls = 0;
  const options = { certificatePem, containerName, csrSpkiSha256, stateDir: "state", originalJobId: receipt.jobId,
    certificateId: receipt.certificateId, assertHeld() {}, execFileImpl: (...args) => { calls++; return exec({ matchingRequests: 1, verified: true })(...args); } };
  for (const value of [null, { ...receipt, jobId: "other" }, { ...receipt, certificateId: "other" },
    { ...receipt, containerName: "other" }, { ...receipt, status: "enrolled_by_agent" },
    { ...receipt, acceptedThumbprint: "foreign" }, { ...receipt, acceptedStore: "My" },
    { ...receipt, acceptedAt: receipt.issuedAt }, { ...receipt, issuedAt: "bad" }]) {
    assert.deepEqual(await inspectPendingStoreRequest({ ...options, readReceiptImpl: () => value }), { status: "unavailable", safeToAccept: false });
  }
  assert.equal(calls, 0);
  let reads = 0;
  assert.deepEqual(await inspectPendingStoreRequest({ ...options, readReceiptImpl: () => ++reads === 1 ? receipt : { ...receipt, issuedAt: "2026-01-02T00:00:00.000Z" } }),
    { status: "unavailable", safeToAccept: false });
  assert.equal(calls, 1);
});

test("pending observation rejects a receipt change or authority loss after the native read", async () => {
  const csrSpkiSha256 = createHash("sha256").update(cert.publicKey.export({ type: "spki", format: "der" })).digest("hex");
  const receipt = { containerName, jobId: "original-job", certificateId: "certificate", status: "generated",
    acceptedThumbprint: null, acceptedStore: null, acceptedAt: null, issuedAt: "2026-01-01T00:00:00.000Z" };
  for (const changed of [{ ...receipt, jobId: "replacement" }, { ...receipt, status: "enrolled_by_agent" }, null]) {
    let reads = 0;
    const result = await inspectPendingStoreRequest({ certificatePem, containerName, csrSpkiSha256, stateDir: "state",
      originalJobId: receipt.jobId, certificateId: receipt.certificateId, assertHeld() {},
      readReceiptImpl: () => ++reads === 1 ? receipt : changed, execFileImpl: exec({ matchingRequests: 1, verified: true }) });
    assert.deepEqual(result, { status: "unavailable", safeToAccept: false });
  }
  let assertions = 0;
  const result = await inspectPendingStoreRequest({ certificatePem, containerName, csrSpkiSha256, stateDir: "state",
    originalJobId: receipt.jobId, certificateId: receipt.certificateId,
    assertHeld() { if (++assertions === 4) throw new Error("lease lost"); },
    readReceiptImpl: () => receipt, execFileImpl: exec({ matchingRequests: 1, verified: true }) });
  assert.deepEqual(result, { status: "unavailable", safeToAccept: false });
});

test("predecessor lookup requires the exact signed fingerprint and a readable key", async () => {
  let calls = 0;
  const fingerprintSha256 = "a".repeat(64);
  const run = (record) => async (value = fingerprintSha256) => observeStoreOnlyPredecessor({ fingerprintSha256: value,
    execFileImpl: (file, args, opts, cb) => { calls++; assert.equal(file, "powershell.exe");
      assert.match(args[3], new RegExp(fingerprintSha256)); cb(null, JSON.stringify(record), ""); return {}; } });
  const good = { fingerprintSha256, thumbprintSha1: "ab".repeat(20), hasPrivateKey: true, serialNumber: "AB12", notAfter: cert.validTo };
  assert.deepEqual(await run(good)(), { existingNotAfter: cert.validTo, existingSerialHex: "AB12", existingThumbprintSha1: "AB".repeat(20) });
  for (const change of [{ fingerprintSha256: "b".repeat(64) }, { hasPrivateKey: false }, { serialNumber: "" }, { notAfter: "invalid" }]) {
    assert.ok((await run({ ...good, ...change })()).error);
  }
  const before = calls;
  assert.deepEqual(await run(good)(null), { existingNotAfter: null, existingSerialHex: null, existingThumbprintSha1: null });
  assert.ok((await observeStoreOnlyPredecessor({})).error);
  assert.equal(calls, before);
});

test("the signed store snapshot prevents destination or predecessor tampering", () => {
  const target = { type: "windows-cert-store", reference: "host.example.test", store: "My" };
  const destinationSha256 = createHash("sha256").update(JSON.stringify(target)).digest("hex");
  const snapshot = { destinationType: "windows-cert-store", predecessorFingerprintSha256: null, destinationSha256, authorizedDnsNames: ["HOST.EXAMPLE.TEST"] };
  assert.equal(storeSnapshotTargetError(snapshot, target), null);
  assert.equal(storeSnapshotTargetError({ ...snapshot, predecessorFingerprintSha256: "a".repeat(64) }, target), null);
  for (const next of [{ ...target, reference: "other.example.test" }, { ...target, store: "Root" }, { type: "windows-iis" }]) {
    assert.ok(storeSnapshotTargetError(snapshot, next));
  }
  assert.ok(storeSnapshotTargetError({ ...snapshot, predecessorFingerprintSha256: "invalid" }, target));
  assert.ok(storeSnapshotTargetError({ ...snapshot, authorizedDnsNames: ["other.example.test"] }, target));
  assert.ok(storeSnapshotTargetError({ destinationType: "windows-cert-store", destinationSha256 }, target));
  assert.equal(storeSnapshotTargetError({}, { type: "windows-iis" }), null);
});

function installation(overrides = {}) {
  const calls = [];
  const thumbprint = cert.fingerprint.replace(/:/g, "");
  const fingerprintSha256 = cert.fingerprint256.replace(/:/g, "").toLowerCase();
  const complete = { status: "complete", thumbprint, fingerprintSha256 };
  const lock = { assertHeld() {}, async run(fn) { return fn(new AbortController().signal); }, release() { calls.push("release"); } };
  return { calls, complete, options: {
    certificatePem, containerName, stateDir: "state", workDir: "work", mode: "initial", certificateValidated: true,
    onBeforeMutation: step => calls.push(step), onInstallStep: async step => calls.push(`journal:${step}`),
    acquireLockImpl: (_dir, store) => { assert.equal(store, "My"); return lock; },
    inspectImpl: async () => { calls.push("inspect"); return calls.filter(x => x === "inspect").length === 1 ? { status: "absent" } : complete; },
    acceptImpl: async ({ store }) => { assert.equal(store, "My"); calls.push("accept"); return { ok: true, thumbprint }; },
    readReceiptImpl: () => null, markReceiptImpl: () => { calls.push("receipt"); return true; }, ...overrides,
  } };
}

test("store installation journals before accept and verifies exact key after it", async () => {
  const item = installation();
  item.options.onAcceptanceVerified = (fingerprint) => {
    assert.equal(fingerprint, item.complete.fingerprintSha256);
    item.calls.push("accepted");
  };
  const result = await installStoreOnlyCertificate(item.options);
  assert.equal(result.status, "succeeded");
  assert.deepEqual(item.calls, ["inspect", "store-accept", "journal:accept", "accept", "inspect", "accepted", "store-acceptance-receipt", "receipt", "release"]);
  item.calls.length = 0;
  item.options.inspectImpl = async () => item.complete;
  assert.equal((await installStoreOnlyCertificate(item.options)).status, "succeeded");
  assert.deepEqual(item.calls, ["store-acceptance-receipt", "receipt", "release"]);
});

test("acceptance diagnostics cannot fail verified store installation", async () => {
  let observed = false;
  const item = installation({ onAcceptanceVerified() { observed = true; throw new Error("log unavailable"); } });
  assert.equal((await installStoreOnlyCertificate(item.options)).status, "succeeded");
  assert.equal(observed, true);
  assert.equal(item.calls.filter((call) => call === "receipt").length, 1);
});

test("observation loss after acceptance preserves the install journal for reconciliation", async () => {
  const item = installation();
  let reads = 0;
  item.options.inspectImpl = async () => {
    if (++reads === 1) return { status: "absent" };
    throw Object.assign(new Error("observer lost"), { code: "OBSERVATION_ADMISSION_DENIED" });
  };
  const result = await installStoreOnlyCertificate(item.options);
  assert.equal(result.status, "failed");
  assert.equal(result.retryableInterrupt, true);
  assert.deepEqual(item.calls, ["store-accept", "journal:accept", "accept", "release"]);
});

test("recovery never repeats accept when a certificate is absent or already installed", async () => {
  let observations = 0;
  const onAcceptanceVerified = () => { observations++; };
  const absent = installation({ mode: "recovery", onAcceptanceVerified, inspectImpl: async () => ({ status: "absent" }) });
  assert.equal((await installStoreOnlyCertificate(absent.options)).status, "failed");
  assert.equal(absent.calls.includes("accept"), false);
  const present = installation({ mode: "recovery", onAcceptanceVerified });
  present.options.inspectImpl = async () => present.complete;
  assert.equal((await installStoreOnlyCertificate(present.options)).status, "succeeded");
  assert.equal(present.calls.includes("accept"), false);
  assert.equal(observations, 0);
});

test("receipt failures require reconciliation and recovery does not accept again", async () => {
  for (const fail of [() => false, () => { throw new Error("write failed"); }]) {
    let attempts = 0;
    const item = installation({ markReceiptImpl: () => { attempts++; return attempts === 1 ? fail() : true; } });
    const result = await installStoreOnlyCertificate(item.options);
    assert.equal(result.status, "failed");
    assert.equal(result.retryableInterrupt, true);
    assert.match(result.errorMessage, /ownership receipt requires reconciliation/);
    assert.equal(item.calls.filter((call) => call === "accept").length, 1);
    item.options.mode = "recovery";
    item.options.inspectImpl = async () => item.complete;
    const recovered = await installStoreOnlyCertificate(item.options);
    assert.equal(recovered.status, "succeeded");
    assert.equal(item.calls.filter((call) => call === "accept").length, 1);
    assert.equal(attempts, 2);
  }
});

test("a paused receipt write rechecks the Store proof before finalizing", async () => {
  for (const stillVerified of [true, false]) {
    const item = installation();
    let reads = 0;
    item.options.inspectImpl = async () => {
      reads++;
      if (reads === 1) return { status: "absent" };
      return reads === 2 || stillVerified ? item.complete : { status: "absent" };
    };
    item.options.beforeReceiptWriteImpl = async signal => {
      assert.equal(signal.aborted, false);
      assert.equal(reads, 2);
      assert.ok(!item.calls.includes("receipt"));
      return true;
    };
    const result = await installStoreOnlyCertificate(item.options);
    assert.equal(reads, 3);
    assert.equal(result.status, stillVerified ? "succeeded" : "failed");
    assert.equal(item.calls.includes("receipt"), stillVerified);
  }
});

test("a recovery receipt requires fresh admission without accepting the certificate again", async () => {
  const item = installation({ mode: "recovery" });
  item.options.inspectImpl = () => item.complete;
  item.options.beforeReceiptWriteImpl = () => {
    item.calls.push("checkpoint");
    return false;
  };
  const result = await installStoreOnlyCertificate(item.options);
  assert.equal(result.status, "failed");
  assert.equal(result.retryableInterrupt, true);
  assert.deepEqual(item.calls, ["checkpoint", "release"]);
});

test("lease or enrollment-lock loss before accept never starts native mutation", async () => {
  const controller = new AbortController();
  let accepts = 0;
  const item = installation({ signal: controller.signal,
    onInstallStep: async () => { controller.abort(); },
    acceptImpl: async () => { accepts++; return { ok: true }; } });
  const result = await installStoreOnlyCertificate(item.options);
  assert.equal(result.status, "failed");
  assert.equal(result.retryableInterrupt, true);
  assert.equal(accepts, 0);
  assert.equal(item.calls.includes("receipt"), false);
});

test("lease loss during accept aborts the native call and preserves the key for reconciliation", async () => {
  const controller = new AbortController();
  let observations = 0;
  const item = installation({ signal: controller.signal,
    onAcceptanceVerified: () => { observations++; },
    acceptImpl: async ({ signal }) => {
      controller.abort();
      assert.equal(signal.aborted, true);
      return { ok: false, reason: "aborted" };
    } });
  const result = await installStoreOnlyCertificate(item.options);
  assert.equal(result.status, "failed");
  assert.equal(result.retryableInterrupt, true);
  assert.equal(item.calls.includes("receipt"), false);
  assert.equal(observations, 0);
});

test("observation loss at the AD CS receipt checkpoint preserves the enrollment for recovery", async () => {
  const store = require("./store-only");
  const original = store.installStoreOnlyCertificate;
  const controller = new AbortController();
  const item = installation();
  const beforeStoreReceiptWrite = checkpointSignal => {
    assert.equal(checkpointSignal.aborted, false);
    item.calls.push("checkpoint");
    controller.abort();
    return true;
  };
  try {
    store.installStoreOnlyCertificate = ({ signal, beforeReceiptWriteImpl }) => {
      assert.strictEqual(signal, controller.signal);
      return original({ ...item.options, signal, beforeReceiptWriteImpl });
    };
    const result = await require("../index").runWindowsIisDeployTail({
      target: { type: "windows-cert-store", reference: "app.example.com", store: "My" },
      storeEnrollmentId: "enrollment", storeDestinationSha256: "a".repeat(64), signal: controller.signal,
      beforeStoreReceiptWrite,
    });
    assert.equal(result.status, "orphaned_unknown_effect");
    assert.equal(result.retryableInterrupt, true);
    assert.match(result.errorMessage, /needsOperatorReconciliation=true/);
    assert.deepEqual(item.calls, ["inspect", "store-accept", "journal:accept", "accept", "inspect", "checkpoint", "release"]);
  } finally {
    store.installStoreOnlyCertificate = original;
  }
});

test("AD CS store proof serializes the active claim with the evidence", async () => {
  const store = require("./store-only");
  const original = store.installStoreOnlyCertificate;
  const fingerprintSha256 = cert.fingerprint256.replace(/:/g, "").toLowerCase();
  const onStoreAcceptanceVerified = () => {};
  let body;
  try {
    store.installStoreOnlyCertificate = async ({ onAcceptanceVerified }) => {
      assert.equal(onAcceptanceVerified, onStoreAcceptanceVerified);
      return { status: "succeeded", storeProof: { fingerprintSha256 } };
    };
    const result = await require("../index").runWindowsIisDeployTail({
      jobId: "job-1", client: { async reportEvidence(value) { body = value; } }, certificatePem,
      target: { type: "windows-cert-store", reference: "app.example.com", store: "My" },
      storeEnrollmentId: "enrollment", storeDestinationSha256: "a".repeat(64), leaseOpts: { claimId: "claim-1" },
      onStoreAcceptanceVerified,
    });
    assert.equal(result.status, "succeeded");
    assert.equal(body.claimId, "claim-1");
    assert.equal(body.evidenceItems[0].fingerprintSha256, fingerprintSha256);
  } finally {
    store.installStoreOnlyCertificate = original;
  }
});

test("failed acceptance, mismatched proof and accepted receipt cannot delete or reaccept a key", async () => {
  let observations = 0;
  const onAcceptanceVerified = () => { observations++; };
  const failed = installation({ onAcceptanceVerified, acceptImpl: async () => ({ ok: false }) });
  assert.equal((await installStoreOnlyCertificate(failed.options)).retryableInterrupt, true);
  assert.equal(failed.calls.includes("receipt"), false);
  let reads = 0;
  const wrongLeaf = installation({ onAcceptanceVerified });
  wrongLeaf.options.inspectImpl = async () => ++reads === 1
    ? { status: "absent" } : { ...wrongLeaf.complete, fingerprintSha256: "f".repeat(64) };
  assert.equal((await installStoreOnlyCertificate(wrongLeaf.options)).status, "failed");
  assert.equal(wrongLeaf.calls.includes("accept"), true);
  assert.equal(wrongLeaf.calls.includes("receipt"), false);
  assert.equal(observations, 0);
  const conflict = installation({ readReceiptImpl: () => ({ containerName, status: "enrolled_by_agent", acceptedThumbprint: "F".repeat(40) }) });
  assert.equal((await installStoreOnlyCertificate(conflict.options)).status, "failed");
  assert.equal(conflict.calls.includes("accept"), false);
  const untrusted = installation({ inspectImpl: async () => ({ status: "complete", thumbprint: "F".repeat(40), fingerprintSha256: "a".repeat(64) }) });
  assert.equal((await installStoreOnlyCertificate(untrusted.options)).status, "failed");
  assert.equal(untrusted.calls.includes("receipt"), false);
  const recoveryMismatch = installation({ mode: "recovery", inspectImpl: async () => ({ status: "error", error: "machine key mismatch" }) });
  assert.equal((await installStoreOnlyCertificate(recoveryMismatch.options)).status, "failed");
  assert.equal(recoveryMismatch.calls.includes("accept"), false);
  assert.equal(recoveryMismatch.calls.includes("receipt"), false);
});

test("lease loss after installation keeps the result recoverable without a second accept", async () => {
  const store = require("./store-only");
  const original = store.installStoreOnlyCertificate;
  const certificatePem = fs.readFileSync(path.join(__dirname, "../verify/fixtures/leaf.crt.pem"), "utf8");
  const fingerprintSha256 = new (require("node:crypto").X509Certificate)(certificatePem).fingerprint256.replace(/:/g, "").toLowerCase();
  let accepts = 0, renewals = 0, evidence = 0, installed = false;
  try {
    store.installStoreOnlyCertificate = async ({ mode }) => {
      if (!installed) { assert.equal(mode, "initial"); accepts++; installed = true; }
      else assert.equal(mode, "recovery");
      return { status: "succeeded", storeProof: { fingerprintSha256 } };
    };
    const args = { jobId: "job-1", client: { async reportEvidence() { evidence++; } }, certificatePem,
      target: { type: "windows-cert-store", reference: "app.example.com", store: "My" }, storeEnrollmentId: "enrollment", storeDestinationSha256: "a".repeat(64),
      leaseOpts: { claimId: "claim-1", leaseClient: { async renewLease() { renewals++; return renewals === 2 ? { ok: false, status: 409 } : { ok: true }; } } } };
    const first = await require("../index").runWindowsIisDeployTail(args);
    assert.equal(first.status, "orphaned_unknown_effect"); assert.match(first.errorMessage, /needsOperatorReconciliation=true/); assert.equal(evidence, 0);
    const recovery = await require("../index").runWindowsIisDeployTail({ ...args, storeRecovery: true });
    assert.equal(recovery.status, "succeeded"); assert.equal(accepts, 1); assert.equal(evidence, 1);
  } finally { store.installStoreOnlyCertificate = original; }
});

test("checks the PowerShell policy before Windows Store issuance or recovery", async () => {
  const native = require("../capabilities/store-platform").isNativeWindowsAmd64();
  for (const issuerKind of ["adcs", "acme"]) {
    for (const action of ["renew", "continue-enrollment"]) {
      const probes = [];
      const result = await require("../index").executeJob({
        job: { action, issuerKind, keyMode: "os-store-managed", mode: "real",
          target: { type: "windows-cert-store", reference: "app.example.com", store: "My" } },
        jobId: "store-policy-test",
        executionContext: { execution: {}, windowsExecFileImpl(file, args, options, done) {
          probes.push(file);
          assert.match(args.at(-1), /LanguageMode$/);
          done(null, "ConstrainedLanguage\r\n", "");
        } },
        client: {},
      });
      assert.equal(result.status, "blocked");
      assert.deepEqual(probes, native ? ["powershell.exe"] : []);
      assert.match(result.errorMessage, native ? /FullLanguage PowerShell.*App Control/ : /not qualified/);
    }
  }
});
