"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const {
  normalizeVaultScanInclude,
  vaultRotationDeadline,
  vaultImportBindingsAreValid,
  applyVaultKvImportDeadline,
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
  const original = { updated_time: "2026-01-31T18:00:00-06:00", custom_metadata: { last_rotated_at: "2026-08-31" } };
  const changed = { ...original, updated_time: "2026-10-31T20:00:00Z" };
  const calculate = (path, data) => vaultRotationDeadline(path, data, policy, now);
  assert.equal(calculate("secret/production/db", changed).deadline, "2027-02-28");
  assert.deepEqual(calculate("secret/production/db", original), calculate("secret/production/db", changed));
  assert.equal(calculate("secret/production-alt/db", original).deadline, "2026-05-01");
  assert.equal(calculate("secret/staging/db", changed).deadline, "2027-01-31");
  assert.equal(calculate("other/db", changed).reason, "no_rule");
  assert.equal(calculate("secret/production/db", { updated_time: changed.updated_time }).reason, "missing_date");
  for (const last_rotated_at of ["2026-11-31", "2026-12-02", "2026-11-01T00:00:00", "2030-01-01T00:00:00Z"]) {
    assert.equal(calculate("secret/production/db", { custom_metadata: { last_rotated_at } }).reason, "invalid_date");
  }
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
