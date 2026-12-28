"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { assertVaultKvImportCompatible } = require("../../apps/api/services/vaultKvMetadata");

test("a stale Vault KV scan cannot replace either side of a certificate change", async () => {
  const scan = {
    source_provider: "vault",
    source_kind: "vault-kv",
    source_observed_at: "2030-01-01T00:00:00Z",
  };
  const newer = { source_observed_at: new Date("2030-01-01T00:00:01Z") };
  for (const [current, incoming] of [["cert", "cert"], ["cert", "key_secret"], ["key_secret", "cert"]]) {
    await assert.rejects(
      assertVaultKvImportCompatible(null, "workspace", { ...scan, category: incoming }, { ...newer, category: current }),
      /newer scan.*scan again/i,
    );
  }
});

test("the current Vault certificate scan can be repeated and a later one can replace it", async () => {
  const scan = {
    source_provider: "vault",
    source_kind: "vault-kv",
    category: "cert",
    source_observed_at: new Date("2030-01-02T00:00:00Z"),
  };
  for (const observedAt of [null, "2030-01-01T00:00:00Z", "2030-01-02T00:00:00Z"]) {
    await assertVaultKvImportCompatible(null, "workspace", scan, { category: "cert", source_observed_at: observedAt });
  }
});
