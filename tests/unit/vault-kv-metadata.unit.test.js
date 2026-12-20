"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const {
  normalizeVaultScanInclude,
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
