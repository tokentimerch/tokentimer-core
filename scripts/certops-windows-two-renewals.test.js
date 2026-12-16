"use strict";
/** Portable report-contract refusal checks. Actual signed scheduler/CNG/IIS/TLS
 * cycles run only in the opted-in installed Windows journey; these synthetic
 * proof fixtures cannot qualify a native environment or expiry cleanup. */
const { test } = require("node:test"),
  assert = require("node:assert/strict");
const {
  assertNativeBinding,
  renewalEnvironments,
  sweep,
  verifyProof,
} = require("../tests/e2e/helpers/certops-windows-two-renewals");
const facts = () => ({
  successfulAutomationCycles: 2,
  automaticSourceAndRealMode: true,
  naturallyDueGenerations: true,
  distinctIdempotencyKeys: true,
  leafAndSpkiChangedTwice: true,
  nativeBindingMatchesLatest: true,
  nativeKeyProfilesVerified: true,
  persistedEvidenceBothCycles: true,
  inventoryMatchesActualLeaf: true,
  profileAndManagementLineagePreserved: true,
  retentionLineageMatchesBothCutovers: true,
  predecessorCustodyPreserved: true,
  noExpiryOrClockOverrides: true,
  expiryCleanupQualified: false,
  scope: "two-unattended-cycles-and-preserved-predecessors-not-expiry-cleanup",
});
test("fresh six-day leaves wait under adaptive scheduling and are due with a configured lead", () => {
  const worker = {
    CERTOPS_SWEEP_CONFIG: {
      "renewal-scheduler": { enableEnv: "SCHEDULE" },
      "lease-reaper": { enableEnv: "REAP" },
    },
  };
  const base = Object.freeze({ CERTOPS_RENEWAL_THRESHOLD_DAYS: "7" });
  const { adaptive, scheduled } = renewalEnvironments(worker, base);
  assert.equal(adaptive.CERTOPS_RENEWAL_THRESHOLD_DAYS, undefined);
  assert.equal(scheduled.CERTOPS_RENEWAL_THRESHOLD_DAYS, "30");
  assert.equal(scheduled.SCHEDULE, "true");
  assert.equal(scheduled.REAP, "false");
  const {
    resolveCertificateRenewalThresholdDays,
  } = require("../apps/api/services/certops/renewalThreshold");
  const leaf = {
    not_before: "2026-01-01T00:00:00Z",
    not_after: "2026-01-07T00:00:00Z",
  };
  assert.equal(resolveCertificateRenewalThresholdDays(leaf, adaptive), 3);
  assert.equal(resolveCertificateRenewalThresholdDays(leaf, scheduled), 30);
  assert.equal(
    resolveCertificateRenewalThresholdDays(
      { ...leaf, profile_renew_before_days: 0 },
      scheduled,
    ),
    0,
  );
});

test("two unattended renewals require native generation evidence lineage and predecessor custody", () => {
  assert.equal(verifyProof(facts()), true);
  const thumbprint = "A".repeat(40);
  const binding = { hash: thumbprint.toLowerCase(), store: "MY", flags: 1 };
  for (const store of ["My", "MY", "my", "mY"])
    assertNativeBinding({ ...binding, store }, thumbprint);
  for (const change of [
    { store: "WebHosting" },
    { store: "My " },
    { store: ["MY"] },
    { store: null },
    { flags: 0 },
    { hash: "B".repeat(40) },
  ])
    assert.throws(() =>
      assertNativeBinding({ ...binding, ...change }, thumbprint),
    );
  for (const field of Object.keys(facts()).filter(
    (field) => facts()[field] === true,
  )) {
    assert.throws(
      () => verifyProof({ ...facts(), [field]: false }),
      undefined,
      field,
    );
    const missing = facts();
    delete missing[field];
    assert.throws(() => verifyProof(missing), undefined, field);
  }
  for (const successfulAutomationCycles of [0, 1, 3, "2"])
    assert.throws(() =>
      verifyProof({ ...facts(), successfulAutomationCycles }),
    );
});
test("a skipped, contended or failed sweep cannot prove eligibility", async () => {
  for (const result of [
    { status: "skipped" },
    { status: "success", result: { lockAcquired: false, errors: [] } },
    { status: "success", result: { lockAcquired: true, errors: [{}] } },
  ]) {
    await assert.rejects(
      sweep(
        { runCertOpsMaintenance: async () => ({ renewalScheduler: result }) },
        {},
        {},
      ),
      assert.AssertionError,
    );
  }
});

test("short repeated cutovers cannot qualify elapsed retention cleanup", () => {
  for (const change of [
    { expiryCleanupQualified: true },
    { scope: "expiry-cleanup-qualified" },
    { scope: "one-successful-and-one-interrupted" },
  ])
    assert.throws(() => verifyProof({ ...facts(), ...change }));
});

test("interrupted DNS never reaches the upstream and both rollback updates can proceed", { timeout: 10000 }, async (t) => {
  const http = require("node:http");
  const { once } = require("node:events");
  const { createDnsProxy } = require("../tests/e2e/windows-real-journey");
  const seen = [];
  const upstream = http.createServer((req, res) => {
    seen.push(req.url);
    req.resume();
    res.writeHead(204).end();
  });
  async function listen(server) {
    t.after(() => {
      server.closeAllConnections();
      server.close();
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    return "http://127.0.0.1:" + server.address().port;
  }
  const dns = createDnsProxy(await listen(upstream));
  const url = await listen(dns.dnsProxy);
  function post(path) {
    return new Promise((resolve, reject) => {
      const req = http.request(url + path, { method: "POST", agent: false }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.once("error", reject);
      req.end("test-only");
    });
  }
  dns.armDns();
  const arrived = once(dns.dnsProxy, "request");
  const aborted = assert.rejects(post("/interrupted"), { code: "ECONNRESET" });
  await arrived;
  assert.equal(dns.barrierObserved(), true);
  assert.equal(dns.heldResponses.size, 1);
  assert.deepEqual(seen, []);
  await dns.releaseDns();
  await aborted;
  assert.equal(dns.barrierObserved(), false);
  assert.equal(dns.heldResponses.size, 0);
  assert.equal(await post("/rollback"), 204);
  assert.equal(await post("/retry"), 204);
  assert.deepEqual(seen, ["/rollback", "/retry"]);
  assert.equal(dns.requestCount(), 3);
});
