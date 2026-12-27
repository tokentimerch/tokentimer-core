"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { enrichObservedItems, createScanChecker } = require("./observation");

test("disabled or unavailable local trust never starts a network check", async () => {
  let calls = 0;
  const check = async () => { calls++; return { verdict: "good" }; };
  assert.equal(await createScanChecker({ enabled: false }, { check }), null);
  let loads = 0;
  const noPolicy = await createScanChecker({ enabled: true, allowedOrigins: [] }, { load: async () => { loads++; }, check });
  const entries = [{ certificatePem: "public", item: { fingerprintSha256: "a".repeat(64), metadata: [] } }];
  await enrichObservedItems(entries, noPolicy);
  assert.deepEqual(entries[0].item.metadata, [{ name: "observedRevocationState", value: "not_configured" }, { name: "observedRevocationPolicy", value: '{"v":1,"origins":0}' }]);
  const disabled = await createScanChecker({ enabled: false, explicitlyDisabled: true }, { load: async () => { loads++; }, check });
  const disabledEntries = [{ certificatePem: "public", item: { fingerprintSha256: "b".repeat(64), metadata: [] } }];
  await enrichObservedItems(disabledEntries, disabled);
  assert.deepEqual(disabledEntries[0].item.metadata, [{ name: "observedRevocationState", value: "disabled" }, { name: "observedRevocationPolicy", value: '{"v":1,"origins":0}' }]);
  assert.equal(loads, 0);
  const checker = await createScanChecker({ enabled: true, allowedOrigins: ["http://pki.example"] }, { load: async () => { throw new Error("store inaccessible"); }, check });
  assert.equal((await checker({})).verdict, "unknown");
  assert.equal(calls, 0);
});

test("same fingerprint is checked once and revocation stays separate from location status", async () => {
  const entries = ["store", "binding"].map((name) => ({ certificatePem: "public", item: { fingerprintSha256: "a".repeat(64), metadata: [{ name: "location", value: name }] } }));
  let calls = 0;
  const now = () => Date.parse("2026-01-01T00:30:00Z");
  await enrichObservedItems(entries, async () => { calls++; return { verdict: "revoked", chainStatus: "valid", checkedAt: "2026-01-01T00:00:00Z", validUntil: "2026-01-01T01:00:00Z" }; }, { now });
  assert.equal(calls, 1);
  for (const { item } of entries) assert.equal(item.metadata.find((m) => m.name === "observedRevocationVerdict").value, "revoked");
});

test("includes the exact revoked intermediate fingerprint in observation metadata", async () => {
  const entries = [{ item: { fingerprintSha256: "a".repeat(64), metadata: [] } }];
  const fingerprint = "b".repeat(64);
  await enrichObservedItems(entries, async () => ({ verdict: "issuer_revoked", chainStatus: "valid", checkedAt: "2026-01-01T00:00:00Z", validUntil: "2026-01-01T01:00:00Z", revokedIssuerFingerprintSha256: fingerprint }), { now: () => Date.parse("2026-01-01T00:30:00Z") });
  assert.equal(entries[0].item.metadata.find((m) => m.name === "observedRevokedIssuerFingerprintSha256").value, fingerprint);
});

test("scan checker preserves the origin of local trust material", async () => {
  let actual;
  const material = { roots: ["explicit-root"], intermediates: ["explicit-intermediate"], systemRoots: ["system-root"], systemIntermediates: ["system-intermediate"], deniedFingerprints: ["a".repeat(40)] };
  const checker = await createScanChecker({ enabled: true, allowedOrigins: ["http://pki.example"] }, { load: () => material, check: (value) => { actual = value; return { verdict: "unknown" }; } });
  await checker({ intermediateCertificates: ["observed-intermediate"] });
  assert.deepEqual(actual.roots, ["explicit-root"]);
  assert.deepEqual(actual.systemRoots, ["system-root"]);
  assert.deepEqual(actual.intermediates, ["explicit-intermediate", "observed-intermediate"]);
  assert.deepEqual(actual.systemIntermediates, ["system-intermediate"]);
  assert.deepEqual(actual.deniedFingerprints, ["a".repeat(40)]);
});

test("failed verification reports unknown with an attempt time, and concurrency is bounded", async () => {
  const entries = Array.from({ length: 10 }, (_, i) => ({ certificatePem: "public", item: { fingerprintSha256: String(i).repeat(64), metadata: [] } }));
  let active = 0, maximum = 0;
  await enrichObservedItems(entries, async () => { active++; maximum = Math.max(maximum, active); await new Promise((resolve) => setTimeout(resolve, 2)); active--; throw new Error("offline"); }, { concurrency: 3 });
  assert.equal(maximum, 3);
  for (const { item } of entries) {
    assert.equal(item.metadata.find((m) => m.name === "observedRevocationVerdict").value, "unknown");
    assert.ok(item.metadata.find((m) => m.name === "observedRevocationCheckedAt").value);
  }
});

const endpoint = (origin, over = {}) => ({ url: `${origin}/ca.crl`, origin, kind: "crl", source: "leaf", ca: "Example CA", approval: "not_approved", outcome: "origin_not_allowed", ...over });
const values = (item) => Object.fromEntries(item.metadata.map(({ name, value }) => [name, value]));

test("disabled and unconfigured monitoring list addresses without a verdict or a check time", async () => {
  for (const [config, state] of [[{ enabled: false, explicitlyDisabled: true, allowedOrigins: ["http://pki.example"] }, "disabled"], [{ enabled: true, allowedOrigins: [], intermediateFiles: ["/missing.pem"] }, "not_configured"]]) {
    let inspected;
    const checker = await createScanChecker(config, {
      load: () => assert.fail("trust stores must not be read"), check: () => assert.fail("no check may start"),
      inspect: async (value) => { inspected = value; return { endpoints: [endpoint("http://pki.example")], endpointCount: 1 }; },
    });
    const item = { fingerprintSha256: "a".repeat(64), metadata: [] };
    await enrichObservedItems([{ certificatePem: "public", item }], checker);
    const found = values(item);
    assert.deepEqual(Object.keys(found), ["observedRevocationState", "observedRevocationPolicy", "observedRevocationEndpoint1"]);
    assert.equal(found.observedRevocationState, state);
    assert.deepEqual(inspected.allowedOrigins, config.allowedOrigins);
    assert.deepEqual(JSON.parse(found.observedRevocationPolicy), { v: 1, origins: config.allowedOrigins.length, endpoints: 1 });
  }
});

test("reports why a check has no verdict and never attaches a reason to a verdict", async () => {
  const run = async (result, now = Date.parse("2026-01-01T00:30:00Z")) => {
    const item = { fingerprintSha256: "a".repeat(64), metadata: [] };
    await enrichObservedItems([{ certificatePem: "public", item }], async () => result, { now: () => now });
    return values(item);
  };
  const checkedAt = "2026-01-01T00:00:00Z", validUntil = "2026-01-01T01:00:00Z", endpoints = [endpoint("http://pki.example")];
  assert.equal((await run({ verdict: "unknown", checkedAt, reason: "responder_unreachable", endpoints })).observedRevocationReason, "responder_unreachable");
  const good = await run({ verdict: "good", chainStatus: "valid", checkedAt, validUntil, reason: "response_stale", endpoints });
  assert.equal(good.observedRevocationVerdict, "good");
  assert.equal("observedRevocationReason" in good, false);
  const fromTheFuture = await run({ verdict: "good", chainStatus: "valid", checkedAt, validUntil }, Date.parse("2025-01-01T00:00:00Z"));
  assert.equal(fromTheFuture.observedRevocationVerdict, "unknown");
  assert.equal(fromTheFuture.observedRevocationReason, "verification_failed");
  // An older helper reports neither a reason nor addresses.
  assert.deepEqual(Object.keys(await run({ verdict: "unknown", chainStatus: "valid", checkedAt })), ["observedRevocationVerdict", "observedRevocationCheckedAt", "observedChainStatus"]);
});

test("an older or failed helper still reports the policy without claiming that no address exists", async () => {
  const config = { enabled: true, allowedOrigins: ["http://pki.example", "http://ocsp.example"] };
  for (const check of [() => ({ verdict: "unknown", chainStatus: "valid", checkedAt: "2026-01-01T00:00:00Z" }), () => { throw new Error("blocked"); }]) {
    const checker = await createScanChecker(config, { load: () => ({ roots: [], intermediates: [] }), check });
    const item = { fingerprintSha256: "a".repeat(64), metadata: [] };
    await enrichObservedItems([{ certificatePem: "public", item }], checker, { now: () => Date.parse("2026-01-01T00:30:00Z") });
    assert.equal(values(item).observedRevocationVerdict, "unknown");
    assert.deepEqual(JSON.parse(values(item).observedRevocationPolicy), { v: 1, origins: 2 });
  }
});

test("unreadable local trust is explained and never treated as a check", async () => {
  const checker = await createScanChecker({ enabled: true, allowedOrigins: ["http://pki.example"] }, {
    load: async () => { throw new Error("store inaccessible"); }, check: () => assert.fail("no check may start"), inspect: async () => null,
  });
  assert.deepEqual(await checker({}), { verdict: "unknown", chainStatus: "unknown", detail: "local trust material unavailable", reason: "chain_unavailable", approvedOriginCount: 1 });
});

test("an oversized trust store is reported without a network check", async () => {
  const checker = await createScanChecker({ enabled: true, allowedOrigins: ["https://ca.test"] }, {
    load() { throw Object.assign(new Error("over limit"), { code: "CERTOPS_TRUST_LIMITS_EXCEEDED" }); },
    inspect() { return {}; },
    check() { throw new Error("must not fetch"); },
  });
  const result = await checker({});
  assert.equal(result.verdict, "unknown");
  assert.equal(result.reason, "trust_limits_exceeded");
});
