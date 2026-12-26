"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const {
  normalizeVaultScanInclude,
  vaultRotationDeadline,
  annotateVaultRotationPreview,
  vaultImportBindingsAreValid,
  applyVaultKvImportDeadline,
  assertVaultKvImportCompatible,
} = require("../../apps/api/services/vaultKvMetadata");
const { isCompleteCleanupScope, isCompleteAutoSyncScope } = require("../../apps/api/services/importCleanup");

const metadata = { source_provider: "vault", source_kind: "vault-kv",
  source_object_id: "secret/apps/db", source_dimensions: { kvDeadline: "needed" } };
const scope = { sourceKind: "vault-kv", complete: true, kvMetadataOnly: true };

test("Vault metadata mode requires explicit disabling of secret value reads", () => {
  assert.throws(() => normalizeVaultScanInclude({ kvMetadata: { mode: "manual" } }), { status: 400 });
  assert.throws(() => normalizeVaultScanInclude({ kv: false, kvMetadata: { mode: "rotation" } }), { status: 400 });
  assert.deepEqual(normalizeVaultScanInclude(), { kv: true, pki: true });
  assert.deepEqual(normalizeVaultScanInclude({ kv: false, kvMetadata: { mode: "manual" } }),
    { kv: false, pki: true, kvMetadata: { mode: "manual" } });
});

test("Vault metadata imports require completed, matching scans and grant no cleanup authority", () => {
  const scan = { completed_at: new Date(), cleanup_scope: { subScopes: [scope] } };
  assert.equal(vaultImportBindingsAreValid(null, [{ kvDeadline: "needed" }], () => null), false);
  assert.equal(vaultImportBindingsAreValid(scan, [{}], () => null), false);
  assert.equal(vaultImportBindingsAreValid(scan, [{ kvDeadline: "needed" }], () => metadata), true);
  assert.equal(isCompleteAutoSyncScope(scope), true);
  assert.equal(isCompleteCleanupScope(scope), false);
});

test("Vault metadata reimports preserve the operator date through repeated scans and content mode", () => {
  const existing = { expiresAt: "2030-02-11", source_dimensions: { kvDeadline: "manual" } };
  for (const kvDeadline of ["needed", "needed", "secret_field"]) {
    const payload = { ...metadata, expiration: "2031-01-01", source_dimensions: { kvDeadline } };
    applyVaultKvImportDeadline(payload, existing);
    assert.equal(payload.expiration, existing.expiresAt);
    assert.equal(payload.source_dimensions.kvDeadline, "manual");
  }
  const newItem = { ...metadata, expiration: "2031-01-01", source_dimensions: { kvDeadline: "needed" } };
  applyVaultKvImportDeadline(newItem, null);
  assert.equal(newItem.expiration, "2099-12-31");
  assert.equal(newItem.source_dimensions.kvDeadline, "needed");
});

test("Vault content reimports follow the provider after an expiry field or certificate changes", async () => {
  const payload = { ...metadata, expiration: "2099-12-31", category: "key_secret", source_dimensions: {} };
  applyVaultKvImportDeadline(payload, { category: "key_secret", expiresAt: "2030-01-01",
    source_dimensions: { kvDeadline: "secret_field" } });
  assert.equal(payload.expiration, "2099-12-31");
  const contentDate = { category: "key_secret", expiresAt: "2031-01-01",
    source_dimensions: { kvDeadline: "manual", kvManualFromContent: true } };
  payload.expiration = "2032-01-01";
  applyVaultKvImportDeadline(payload, contentDate);
  assert.equal(payload.expiration, "2032-01-01");
  const manualScan = { ...metadata, source_dimensions: { kvDeadline: "needed" } };
  applyVaultKvImportDeadline(manualScan, contentDate);
  assert.equal(manualScan.expiration, contentDate.expiresAt);
  assert.equal(manualScan.source_dimensions.kvManualFromContent, true);
  await assertVaultKvImportCompatible(null, "workspace", payload, { category: "cert" });
  await assert.rejects(assertVaultKvImportCompatible(null, "workspace", metadata, { category: "cert" }),
    /A certificate already tracks/);
});

const policy = [
  { prefix: "secret/production", months: 6, dateSource: "custom_metadata.last_rotated_at" },
  { prefix: "secret", months: 3, dateSource: "updated_time" },
];
const now = new Date("2026-12-01T00:00:00Z");

test("rotation policies validate sources and apply the first segment-aligned rule", () => {
  const include = { kv: false, kvMetadata: { mode: "rotation", rules: policy } };
  assert.deepEqual(normalizeVaultScanInclude(include).kvMetadata.rules, policy);
  assert.throws(() => normalizeVaultScanInclude({ ...include, kv: true }), { status: 400 });
  for (const invalid of [{ months: 0 }, { months: 121 }, { months: 3.5 }, { dateSource: "created_time" }, { prefix: "" }]) {
    assert.throws(() => normalizeVaultScanInclude({ ...include, kvMetadata: { mode: "rotation", rules: [{ ...policy[0], ...invalid }] } }), { status: 400 });
  }
  const original = {
    current_version: 1,
    versions: { 1: { created_time: "2026-01-31T18:00:00-06:00" } },
    updated_time: "2026-01-31T18:00:00-06:00",
    custom_metadata: { last_rotated_at: "2026-08-31" },
  };
  const changed = { ...original, updated_time: "2026-10-31T20:00:00Z" };
  const calculate = (path, data) => vaultRotationDeadline(path, data, policy, now);
  assert.equal(calculate("secret/production/db", changed).deadline, "2027-02-28");
  assert.deepEqual(calculate("secret/production/db", original), calculate("secret/production/db", changed));
  assert.equal(calculate("secret/production-alt/db", original).deadline, "2026-05-01");
  assert.equal(calculate("secret/staging/db", changed).deadline, "2026-05-01");
  assert.equal(calculate("other/db", changed).reason, "no_rule");
  assert.equal(calculate("secret/production/db", { updated_time: changed.updated_time }).reason, "missing_date");
  for (const last_rotated_at of ["2026-11-31", "2026-12-02", "2026-11-01T00:00:00", "2030-01-01T00:00:00Z"]) {
    assert.equal(calculate("secret/production/db", { custom_metadata: { last_rotated_at } }).reason, "invalid_date");
  }
});

test("KV rotation follows only the current version, even when OpenBao updates metadata", () => {
  const calculate = (version) => vaultRotationDeadline("secret/staging/db", {
    updated_time: "2026-10-01T00:00:00Z",
    current_version: 3,
    versions: { 1: { created_time: "2026-01-01T00:00:00Z" }, 3: version },
  }, policy, new Date("2026-12-01T00:00:00Z"));
  assert.equal(calculate({ created_time: "2026-04-29T15:00:00Z" }).deadline, "2026-07-29");
  assert.equal(calculate({}).reason, "missing_date");
  assert.equal(calculate({ created_time: "invalid" }).reason, "invalid_date");
  assert.equal(calculate({ created_time: "2030-01-01T00:00:00Z" }).reason, "invalid_date");
});

test("rotation imports trust the bound deadline and preserve prior dates when necessary", () => {
  const kvRotation = { ...policy[0], referenceDate: "2026-08-31", deadline: "2027-02-28" };
  const candidate = () => ({ ...metadata, expiration: "2031-01-01", source_dimensions: { kvDeadline: "rotation_policy", kvRotation } });
  const bound = { ...candidate(), kvDeadline: "rotation_policy" };
  const scan = { completed_at: new Date(), cleanup_scope: { subScopes: [scope] } };
  assert.equal(vaultImportBindingsAreValid(null, [bound], () => null), false);
  assert.equal(vaultImportBindingsAreValid(scan, [bound], () => bound), true);
  applyVaultKvImportDeadline(bound, null);
  assert.equal(bound.expiration, "2027-02-28");
  const manual = candidate();
  applyVaultKvImportDeadline(manual, { expiresAt: "2032-01-01", source_dimensions: { kvDeadline: "manual" } });
  assert.deepEqual(manual.source_dimensions, { kvDeadline: "manual" });
  assert.equal(manual.expiration, "2032-01-01");
  const missing = { ...metadata, source_dimensions: { kvDeadline: "needed", kvRotation: { reason: "no_rule" } } };
  applyVaultKvImportDeadline(missing, { expiresAt: bound.expiration, source_dimensions: bound.source_dimensions });
  assert.deepEqual(missing.source_dimensions, bound.source_dimensions);
  assert.equal(missing.expiration, bound.expiration);
});

test("rotation preview reports a retained manual or unavailable deadline", async () => {
  const scan = { instance: "vault-instance", ownerKey: "vault-owner" };
  const make = (path, rotation) => ({ name: path.slice(path.lastIndexOf("/") + 1),
    sourceKind: "vault-kv", sourceObjectId: path, location: "vault:" + path, kvRotation: rotation });
  const calculated = { prefix: "secret/prod", deadline: "2027-03-01" };
  const missing = { prefix: "secret/prod", reason: "missing_date" };
  const manual = make("secret/prod/manual", calculated);
  const prior = make("secret/prod/prior", missing);
  const replaceable = make("secret/prod/replaceable", calculated);
  const pending = make("secret/prod/pending", missing);
  const certificate = make("secret/prod/cert", missing);
  const client = { query: async (query, bindings) => {
    assert.match(query, /t\.workspace_id = \$1/);
    assert.match(query, /source_object_id IS NULL/);
    assert.deepEqual(bindings.slice(0,3), ["workspace", scan.instance, scan.ownerKey]);
    assert.equal(bindings[3].length, 5);
    return { rows: [
      { object_id: manual.sourceObjectId, expiresAt: "2031-01-01", source_dimensions: { kvDeadline: "manual" } },
      { object_id: prior.sourceObjectId, expiresAt: "2030-01-02", source_dimensions: { kvDeadline: "rotation_policy" } },
      { object_id: replaceable.sourceObjectId, expiresAt: "2030-01-02" },
      { object_id: pending.sourceObjectId, expiresAt: "2099-12-31", source_dimensions: { kvDeadline: "needed" } },
      { object_id: certificate.sourceObjectId, category: "cert", expiresAt: "2030-07-01" },
    ] };
  } };
  await annotateVaultRotationPreview(client, "workspace", scan, [manual, prior, replaceable, pending, certificate]);
  assert.deepEqual(manual.kvRetainedDeadline, { date: "2031-01-01", reason: "manual" });
  assert.deepEqual(prior.kvRetainedDeadline, { date: "2030-01-02", reason: "unavailable" });
  assert.equal(replaceable.kvRetainedDeadline, undefined);
  assert.equal(pending.kvRetainedDeadline, undefined);
  assert.equal(certificate.kvRetainedDeadline, undefined);
});
