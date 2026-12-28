"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { migrations, validateMigrationHistory } = require("../../apps/api/migrations/migrate");
const { composeMigrations } = require("../../apps/api/migrations/compose-migrations");
const beforeStore = ({ version }) => !(version >= 115 && version <= 121) && version !== 125 && version !== 126;

test("released ledger appends rotation after current reserved migrations", () => {
  const released = migrations.filter(({ version }) => version <= 111).map(({ version, name }) => ({ version, name }));
  assert.doesNotThrow(() => validateMigrationHistory(released));
  const plan = composeMigrations(migrations, released);
  assert.deepEqual(plan.filter(({ name }) => name.startsWith("agent_credential_rotation")).map(({ version, name }) => ({ version, name })), [
    { version: 123, name: "agent_credential_rotations" },
    { version: 124, name: "agent_credential_rotation_ack" },
  ]);
  const applied = plan.map(({ version, name }) => ({ version, name }));
  assert.doesNotThrow(() => validateMigrationHistory(applied));
  assert.deepEqual(composeMigrations(migrations, applied), plan);
});

test("ambiguous rotation previews fail before composition", () => {
  for (const row of [
    { version: 109, name: "agent_credential_rotations" },
    { version: 110, name: "agent_credential_rotation_ack" },
    { version: 110, name: "agent_credential_rotations" },
  ]) {
    assert.throws(() => validateMigrationHistory([row]), /Unsupported ambiguous agent credential rotation preview history/);
    assert.throws(() => composeMigrations(migrations, [row]), /Unsupported ambiguous agent credential rotation preview history/);
  }
});

test("rotation acknowledgement cannot precede its preparation schema", () => {
  const released = migrations.filter(({ version }) => version <= 111).map(({ version, name }) => ({ version, name }));
  assert.throws(() => composeMigrations(migrations, [...released, { version: 124, name: "agent_credential_rotation_ack" }]), /incomplete dependency agent_credential_rotation_ack/);
  assert.throws(() => composeMigrations(migrations, [...released, { version: 115, name: "agent_credential_rotation_ack" }]), /Unsupported Core migration history/);
});

test("the prior 114/115 rotation ledger keeps its exact identities", () => {
  const recorded = migrations.filter(({ version }) => version <= 113).map(({ version, name }) => ({ version, name }));
  recorded.push({ version: 114, name: "agent_credential_rotations" }, { version: 115, name: "agent_credential_rotation_ack" });
  const plan = composeMigrations(migrations, recorded);
  assert.deepEqual(plan.filter(({ name }) => name.startsWith("agent_credential_rotation")).map(({ version, name }) => ({ version, name })), recorded.slice(-2));
  assert.doesNotThrow(() => validateMigrationHistory(recorded));
  assert.deepEqual(composeMigrations(migrations, plan), plan);
});

test("the 114/115 rotation preview retains its ledger as reserved features arrive", () => {
  const legacy = migrations.filter(beforeStore).filter(entry => !["distribution_pagerduty_recovery", "certops_observed_revocation"].includes(entry.name)).map((entry) => entry.name === "agent_credential_rotations" ? { ...entry, version: 114 }
    : entry.name === "agent_credential_rotation_ack" ? { ...entry, version: 115 } : entry);
  const base = legacy.filter(({ version }) => version >= 70 && version <= 77);
  const provider = ["certops_installed_file_distribution", "auto_sync_provider_stats", "auto_sync_run_metrics", "certops_material_providers"]
    .map((name, index) => ({ version: 78 + index, name }));
  const history = composeMigrations(legacy, [...base, ...provider]).map(({ version, name }) => ({ version, name }));
  assert.deepEqual(history.filter(({ name }) => name.startsWith("agent_credential_rotation")), [
    { version: 114, name: "agent_credential_rotations" },
    { version: 115, name: "agent_credential_rotation_ack" },
  ]);
  const registry = migrations;
  const plan = composeMigrations(registry, history);
  assert.deepEqual(plan.slice(0, history.length).map(({ version, name }) => ({ version, name })), history);
  for (let end = history.length; end <= plan.length; end++) {
    assert.deepEqual(composeMigrations(registry, plan.slice(0, end)), plan);
  }
  const tampered = plan.map((entry) => entry.version === 116 ? { ...entry, name: "certops_observed_revocation" } : entry);
  assert.throws(() => composeMigrations(registry, tampered), /Unsupported Core migration history/);
});

test("an unrecognized earlier alias does not make a rotation preview safe", () => {
  const invalid = [{ version: 78, name: "certops_material_providers" }, { version: 109, name: "agent_credential_rotations" }];
  assert.throws(() => composeMigrations(migrations, invalid), /Unsupported Core migration history/);
});

test("reviewed rotation preview remains exact and rejects gaps or swapped rows", () => {
  const original = migrations.filter(x => x.version <= 85 || [92, 93].includes(x.version));
  const names = ["operator_connections", "operator_enrollment_grants", "operator_action_requests"];
  const prior = [...original, ...names.map((name, i) => ({ ...migrations.find(x => x.name === name), version: 94 + i }))];
  const legacy = migrations.filter(beforeStore).filter(x => x.version < 127 && !["certops_retirement_dossiers", "certops_material_reconciliation", "distribution_pagerduty_recovery", "certops_observed_revocation"].includes(x.name));
  const history = composeMigrations(legacy, prior).map(({ version, name }) => ({ version, name }));
  assert.equal(history.find(x => x.name === "agent_credential_rotations").version, 110);
  assert.equal(history.find(x => x.name === "agent_credential_rotation_ack").version, 111);
  const plan = composeMigrations(migrations, history);
  assert.deepEqual(plan.slice(0, history.length).map(({ version, name }) => ({ version, name })), history);
  assert.deepEqual(composeMigrations(migrations, plan), plan);
  const withRetirement = composeMigrations(migrations.filter(beforeStore).filter(({ version }) => version < 127), history);
  assert.equal(withRetirement.find(x => x.name === "certops_retirement_dossiers").version, 120);
  assert.equal(withRetirement.find(x => x.name === "certops_material_reconciliation").version, 121);
  const previous = composeMigrations(migrations.filter(({ version }) => version < 136), withRetirement);
  const upgraded = composeMigrations(migrations, withRetirement);
  assert.deepEqual(upgraded.slice(0, -9), previous);
  const [digest, logReason, storeOnly, restore, receipts, tokens, renewals, adminOrigin, ownerContact] = upgraded.slice(-9);
  assert.equal(digest.name, "workspace_weekly_digest_day");
  assert.equal(digest.version, previous.at(-1).version + 1);
  assert.equal(logReason.name, "certops_agent_log_disabled_reason");
  assert.equal(logReason.version, digest.version + 1);
  assert.equal(storeOnly.name, "certops_store_only_connector");
  assert.equal(storeOnly.version, logReason.version + 1);
  assert.equal(restore.name, "certops_identity_restore");
  assert.equal(restore.version, storeOnly.version + 1);
  assert.equal(receipts.name, "certops_acme_file_issuance_receipts");
  assert.equal(receipts.version, restore.version + 1);
  assert.equal(tokens.name, "workspace_automation_tokens");
  assert.equal(tokens.version, receipts.version + 1);
  assert.equal(renewals.name, "automation_renewal_requests");
  assert.equal(renewals.version, tokens.version + 1);
  assert.equal(adminOrigin.name, "system_admin_membership_origin");
  assert.equal(adminOrigin.version, renewals.version + 1);
  assert.equal(ownerContact.name, "workspace_automatic_owner_contact");
  assert.equal(ownerContact.version, adminOrigin.version + 1);
  for (let length = withRetirement.length; length <= upgraded.length; length++) {
    assert.deepEqual(composeMigrations(migrations, upgraded.slice(0, length)), upgraded);
  }
  assert.throws(() => composeMigrations(migrations, [...previous, { ...digest, version: digest.version + 1 }]), /Unsupported Core migration history/);
  assert.throws(() => composeMigrations(migrations, [...upgraded, { ...digest, version: ownerContact.version + 1 }]), /duplicate entries/);
  assert.throws(() => composeMigrations(migrations, history.filter(x => x.version !== 105)), /Unsupported Core migration history/);
  const swapped = history.map(x => x.version === 110 ? { ...x, version: 111 } : x.version === 111 ? { ...x, version: 110 } : x);
  assert.throws(() => composeMigrations(migrations, swapped), /Unsupported Core migration history/);
});

test("complete credential rotation preview upgrades without rewriting its ledger", () => {
  const original = migrations.filter(({ version }) => version <= 85 || (version >= 92 && version <= 95) || (version >= 98 && version <= 111))
    .map(({ version, name }) => ({ version, name }));
  const history = [...original, { version: 112, name: "agent_credential_rotations" }, { version: 113, name: "agent_credential_rotation_ack" }];
  const plan = composeMigrations(migrations, history);
  const applied = plan.map(({ version, name }) => ({ version, name }));
  assert.deepEqual(applied.filter(({ version }) => version <= 113), history);
  assert.doesNotThrow(() => validateMigrationHistory(history));
  assert.doesNotThrow(() => validateMigrationHistory(applied));
  assert.deepEqual(composeMigrations(migrations, applied), plan);
  for (let end = history.length; end <= applied.length; end++) {
    assert.deepEqual(composeMigrations(migrations, applied.slice(0, end)), plan);
  }
  const mutations = [
    history.filter(({ version }) => version !== 105),
    history.filter(({ version }) => version !== 113),
    history.map((row) => row.version === 110 ? { ...row, name: "auto_sync_owner_username" } : row),
    history.map((row) => row.version === 112 ? { ...row, name: "agent_credential_rotation_ack" } : row.version === 113 ? { ...row, name: "agent_credential_rotations" } : row),
    applied.filter(({ version }) => version !== 114),
  ];
  for (const invalid of mutations) assert.throws(() => composeMigrations(migrations, invalid), /Unsupported/);
});
