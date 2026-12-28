"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { migrations, validateMigrationHistory } = require("../../apps/api/migrations/migrate");
const { composeMigrations } = require("../../apps/api/migrations/compose-migrations");
const ledger = migrations.map(({ version, name }) => ({ version, name }));
const soloApproval = ledger.find(({ name }) => name === "certops_solo_approval_authority");
const preview = [...ledger.filter((row) => row.version <= 108), { version: 109, name: "certops_retirement_dossiers" }];
const appended = [
  { version: 110, name: "certops_period_creator_delete" },
  { version: 111, name: "recipient_member_verification" },
  { version: 112, name: "auto_sync_owner_username" },
  { version: 113, name: "certops_material_reconciliation" },
  { version: 114, name: "distribution_pagerduty_recovery" },
  { version: 115, name: "agent_credential_rotations" },
  { version: 116, name: "agent_credential_rotation_ack" },
];
test("retirement preview preserves identities through partial released-main upgrades", () => {
  const observedFirst = [...appended.slice(0, 5), { version: 115, name: "certops_observed_revocation" }];
  for (const history of [appended, observedFirst]) {
    for (let count = 0; count <= history.length; count++) {
      const rows = [...preview, ...history.slice(0, count)];
      validateMigrationHistory(rows);
      const plan = composeMigrations(migrations, rows).map(({ version, name }) => ({ version, name }));
      assert.deepEqual(plan.slice(0, rows.length), rows);
      assert.deepEqual(plan.slice(preview.length).map(row => row.name).sort(),
        ledger.filter(row => row.version >= 109 && row.name !== "certops_retirement_dossiers").map(row => row.name).sort());
      validateMigrationHistory(plan);
      assert.deepEqual(composeMigrations(migrations, plan).map(({version,name}) => ({version,name})), plan);
    }
  }
});

test("retirement preview keeps an already applied rotation tail before recovery", () => {
  const oldAppend = [...appended.slice(0, 4),
    {version:114,name:"agent_credential_rotations"}, {version:115,name:"agent_credential_rotation_ack"}];
  const prior = [...preview, ...oldAppend, {version:116,name:"distribution_pagerduty_recovery"},
    {version:117,name:"certops_observed_revocation"}, {version:118,name:"auto_sync_creation_expiration"}];
  for (let count = 5; count <= 9; count++) {
    const rows = prior.slice(0, preview.length + count);
    validateMigrationHistory(rows);
    const plan = composeMigrations(migrations, rows).map(({ version, name }) => ({ version, name }));
    assert.deepEqual(plan.slice(0, rows.length), rows);
    assert.equal(plan.find(({ name }) => name === "agent_credential_rotation_ack").version, 115);
    if (count >= 8) {
      const expected = [...rows, ...ledger.filter(row => !rows.some(old => old.name === row.name))
        .map(({ name }, index) => ({ version: rows.at(-1).version + 1 + index, name }))];
      assert.deepEqual(plan, expected);
    }
    assert.deepEqual(composeMigrations(migrations, plan).map(({ version, name }) => ({ version, name })), plan);
  }
});

test("compact previews preserve automation and membership history that predates ACME receipts", () => {
  const sso = [...ledger.filter((row) => row.version <= 114), { version: 115, name: "shared_sso_schema" }];
  const identities = (rows) => rows.map(({ version, name }) => ({ version, name }));
  const later = [140, 143, 144, 145, 146, 147];
  const oldRegistry = migrations.filter(({ version }) => !later.includes(version) && version <= 148);
  for (const initial of [preview, sso]) {
    const before = identities(composeMigrations(oldRegistry, initial));
    const start = before.findIndex(({ name }) => name === "workspace_automation_tokens");
    assert.deepEqual(before.slice(start).map(({ name }) => name), [
      "workspace_automation_tokens", "automation_renewal_requests", "system_admin_membership_origin",
    ]);
    for (let count = 1; count <= 3; count++) {
      const applied = before.slice(0, start + count);
      const plan = identities(composeMigrations(migrations, applied));
      assert.deepEqual(plan.slice(0, applied.length), applied);
      assert.equal(plan[applied.length].name, "certops_acme_file_issuance_receipts");
      validateMigrationHistory(plan);
      assert.deepEqual(identities(composeMigrations(migrations, plan)), plan);
    }
    const swapped = before.slice();
    swapped[start] = { ...before[start], name: before[start + 1].name };
    swapped[start + 1] = { ...before[start + 1], name: before[start].name };
    assert.throws(() => composeMigrations(migrations, swapped), /Unsupported Core/);
    assert.throws(() => composeMigrations(migrations, before.filter((_, i) => i !== start + 1)), /Unsupported Core/);
  }
});

test("an upgraded preview receives migrations 143 to 147 before or after 148 and 149", () => {
  const identities = (rows) => rows.map(({ version, name }) => ({ version, name }));
  const reserved = [143, 144, 145, 146, 147];
  const present = new Set(migrations.map(({ version }) => version));
  // Stand-ins until the reserved migrations are part of the registry.
  const registry = [...migrations, ...[...reserved, 149].filter((version) => !present.has(version))
    .map((version) => ({ version, name: `reserved_${version}`, sql: "SELECT 1" }))];
  const nameOf = (number) => registry.find(({ version }) => version === number).name;
  const available = (versions) => registry.filter(({ version }) => version < 143 || versions.includes(version));
  const base = identities(composeMigrations(available([]), [...preview, ...appended]));
  const append = (rows, versions) => [...rows, ...versions.map((number, index) =>
    ({ version: rows.at(-1).version + 1 + index, name: nameOf(number) }))];
  for (const releases of [[reserved, [148], [149]], [[148], reserved, [149]], [[148], [149], reserved]]) {
    let applied = base;
    const released = [];
    for (const added of releases) {
      released.push(...added);
      const complete = append(applied, added);
      // An interrupted upgrade resumes with the same plan.
      for (let count = applied.length; count <= complete.length; count++) {
        assert.deepEqual(identities(composeMigrations(available(released), complete.slice(0, count))), complete);
      }
      applied = complete;
    }
  }
  assert.throws(() => composeMigrations(registry, append(base, [148, 144])), /Unsupported Core/);
});

const storeDefinitions = [
  [115,"store_issuance_explicit_renewal_consent"],
  [116,"certops_acme_store_enrollment_identity"],
  [117,"certops_adcs_expected_identity_receipts"],
  [126,"certops_adcs_receipt_deadline"],
].map(([version,name]) => ({version,name,sql:"SELECT 1"}));

test("retirement previews preserve Store prefixes with recovery and rotation arriving later", () => {
  const registry = migrations;
  const base = appended.slice(0,4).map(row => row.name);
  const store = storeDefinitions.map(row => row.name);
  const rotation = ["agent_credential_rotations","agent_credential_rotation_ack"];
  const recovery = "distribution_pagerduty_recovery";
  const preserve = (rows) => {
    const before = JSON.stringify(rows);
    const plan = composeMigrations(registry, rows);
    assert.equal(JSON.stringify(rows), before);
    assert.deepEqual(plan.slice(0,rows.length).map(({version,name}) => ({version,name})), rows);
    assert.deepEqual(composeMigrations(registry,plan), plan);
    for (let end=rows.length;end<=plan.length;end++) {
      assert.deepEqual(composeMigrations(registry,plan.slice(0,end)), plan);
    }
  };
  const canonical = [...base,...registry.filter(row => row.version>=114).map(row => row.name)];
  const fresh = composeMigrations(registry,preview);
  assert.deepEqual(fresh.slice(preview.length).map(row => row.name), canonical);
  for (let count=0;count<=store.length;count++) {
    const priorNames = [...base,...store.slice(0,count)];
    const prior = [...preview,...priorNames.map((name,index) => ({version:110+index,name}))];
    const continued = composeMigrations(registry,prior);
    const missing = registry.filter(row => row.version>=114 && !priorNames.includes(row.name));
    assert.deepEqual(continued.slice(prior.length).map(row => row.name), missing.map(row => row.name));
    const tail = [...store.slice(0,count),recovery,...store.slice(count)];
    for (let cut=0;cut<=tail.length;cut++) {
      const names = [...base,...tail.slice(0,cut),...rotation,...tail.slice(cut)];
      const rows = [...preview,...names.map((name,index) => ({version:110+index,name}))];
      for (let end=preview.length;end<=rows.length;end++) preserve(rows.slice(0,end));
    }
  }
});

test("retirement Store composition rejects swapped, missing and unknown suffix identities", () => {
  const registry = migrations;
  const names = [...appended.slice(0,4).map(row => row.name),
    ...storeDefinitions.map(row => row.name),"distribution_pagerduty_recovery",
    "agent_credential_rotations","agent_credential_rotation_ack"];
  const rows = [...preview,...names.map((name,index) => ({version:110+index,name}))];
  const swapped = rows.map(row => row.version===114 ? {...row,name:names[5]}
    : row.version===115 ? {...row,name:names[4]} : row);
  for (const invalid of [swapped,rows.filter(row => row.version!==115),
    rows.map(row => row.version===114 ? {...row,name:"unrecognized_store_schema"} : row),
    rows.map(row => row.name==="agent_credential_rotations" ? {...row,name:"agent_credential_rotation_ack"}
      : row.name==="agent_credential_rotation_ack" ? {...row,name:"agent_credential_rotations"} : row)]) {
    assert.throws(() => composeMigrations(registry,invalid), /Unsupported Core/);
  }
});
test("retirement preview retains a recorded Store receipt deadline and appends IIS", () => {
  const store = ["store_issuance_explicit_renewal_consent", "certops_acme_store_enrollment_identity",
    "certops_adcs_expected_identity_receipts", "certops_adcs_receipt_deadline"];
  const recovery = "distribution_pagerduty_recovery";
  const observed = "certops_observed_revocation";
  const base = appended.slice(0, 4).map(({ name }) => name);
  const iis = ledger.filter(({ version }) => version >= 118 && version <= 121).map(({ name }) => name);
  const at = (names, first = 110) => names.map((name, index) => ({ version: first + index, name }));
  const identities = (rows) => rows.map(({ version, name }) => ({ version, name }));
  for (const tail of [[...base, recovery, observed, ...store],
    [...base, recovery, ...store.slice(0, 3), observed, store[3]], [...base, ...store, recovery, observed]]) {
    const recorded = [...preview, ...at(tail)];
    const missing = [...iis, "agent_credential_rotations", "agent_credential_rotation_ack",
      "certops_adcs_preflight_lookup_index", "auto_sync_creation_expiration", "shared_sso_schema",
      "certops_acme_store_cancelled", ...(soloApproval ? [soloApproval.name] : []),
      "workspace_weekly_digest_day", "certops_agent_log_disabled_reason", "certops_store_only_connector",
      "certops_identity_restore", "certops_acme_file_issuance_receipts", "workspace_automation_tokens", "automation_renewal_requests",
      "certops_deployment_destination_operations", "certops_deployment_destination_ownership",
      "certops_deployment_destination_observation", "certops_controller_destination_domain_fence",
      "certops_destination_ownership_transition", "system_admin_membership_origin", "workspace_automatic_owner_contact"];
    const expected = [...recorded, ...at(missing, 110 + tail.length)];
    validateMigrationHistory(recorded);
    assert.deepEqual(identities(composeMigrations(migrations, recorded)), expected);
    validateMigrationHistory(expected);
    assert.deepEqual(identities(composeMigrations(migrations, expected)), expected);
  }

  const wrongOrder = [...preview, ...at([...base, recovery, observed, store[3], ...store.slice(0, 3)])];
  assert.throws(() => validateMigrationHistory(wrongOrder), /Unsupported Core.*migration history/);
});

test("an applied expiration preview keeps its migration identity while adding observed revocation", () => {
  const originalExpiration = { version: 115, name: "auto_sync_creation_expiration" };
  const observedRevocation = { version: 116, name: "certops_observed_revocation" };
  const sso = { version: 117, name: "shared_sso_schema" };
  const priorTails = [ledger.filter((row) => row.version <= 114), [...preview, ...appended.slice(0, 5)]];
  for (const prior of priorTails) {
    for (const applied of [[originalExpiration], [originalExpiration, observedRevocation]]) {
      const recorded = [...prior, ...applied];
      validateMigrationHistory(recorded);
      const plan = composeMigrations(migrations, recorded).map(({ version, name }) => ({ version, name }));
      assert.deepEqual(plan.slice(0, recorded.length), recorded);
      assert.deepEqual(plan.map(({ name }) => name).sort(), migrations.map(({ name }) => name).sort());
      validateMigrationHistory(plan);
      assert.deepEqual(composeMigrations(migrations, plan).map(({ version, name }) => ({ version, name })), plan);
    }
  }
  assert.throws(() => validateMigrationHistory([...ledger.filter((row) => row.version <= 113), originalExpiration]),
    /Unsupported Core migration history/);
});
test("released main retains identities before appending retirement", () => {
  const rows = ledger.filter((row) => row.version <= 111);
  validateMigrationHistory(rows);
  assert.deepEqual(composeMigrations(migrations, rows).map(({ version, name }) => ({ version, name })), ledger);
});
test("retirement preview with the preflight index retains its ledger when secure-agent tails arrive", () => {
  const earlierRegistry = migrations.filter(({ version }) => version <= 125)
    .filter(({ name }) => !["distribution_pagerduty_recovery", "agent_credential_rotations", "agent_credential_rotation_ack", "certops_adcs_receipt_deadline", "auto_sync_creation_expiration", "shared_sso_schema", "certops_acme_store_cancelled"].includes(name))
    .map((row) => row.version >= 115 && row.version <= 122 ? { ...row, version: row.version - 1 } : row);
  const before = composeMigrations(earlierRegistry, preview);
  assert.equal(before.find((row) => row.name === "certops_adcs_preflight_lookup_index").version, 122);

  const registry = migrations;
  const after = composeMigrations(registry, before);
  assert.deepEqual(after.slice(0, before.length), before);
  assert.deepEqual(after.slice(before.length).map(({ version, name }) => ({ version, name })), [
    { version: 123, name: "distribution_pagerduty_recovery" },
    { version: 124, name: "agent_credential_rotations" },
    { version: 125, name: "agent_credential_rotation_ack" },
    { version: 126, name: "certops_adcs_receipt_deadline" },
    { version: 127, name: "auto_sync_creation_expiration" },
    { version: 128, name: "shared_sso_schema" },
    { version: 129, name: "certops_acme_store_cancelled" },
    ...(soloApproval ? [{ version: 130, name: soloApproval.name }] : []),
    { version: soloApproval ? 131 : 130, name: "workspace_weekly_digest_day" },
    { version: soloApproval ? 132 : 131, name: "certops_agent_log_disabled_reason" },
    { version: soloApproval ? 133 : 132, name: "certops_store_only_connector" },
    { version: soloApproval ? 134 : 133, name: "certops_identity_restore" },
    { version: soloApproval ? 135 : 134, name: "certops_acme_file_issuance_receipts" },
    { version: soloApproval ? 136 : 135, name: "workspace_automation_tokens" },
    { version: soloApproval ? 137 : 136, name: "automation_renewal_requests" },
    { version: soloApproval ? 138 : 137, name: "certops_deployment_destination_operations" },
    { version: soloApproval ? 139 : 138, name: "certops_deployment_destination_ownership" },
    { version: soloApproval ? 140 : 139, name: "certops_deployment_destination_observation" },
    { version: soloApproval ? 141 : 140, name: "certops_controller_destination_domain_fence" },
    { version: soloApproval ? 142 : 141, name: "certops_destination_ownership_transition" },
    { version: soloApproval ? 143 : 142, name: "system_admin_membership_origin" },
    { version: soloApproval ? 144 : 143, name: "workspace_automatic_owner_contact" },
  ]);
  assert.deepEqual(composeMigrations(registry, after), after);
  const forged = after.map((row) => ({ ...row }));
  const sso = forged.find((row) => row.name === "shared_sso_schema");
  const cancellation = forged.find((row) => row.name === "certops_acme_store_cancelled");
  [sso.name, cancellation.name] = [cancellation.name, sso.name];
  assert.throws(() => composeMigrations(registry, forged), /Unsupported Core retirement preview/);
});
test("retirement preview rejects forged or non-prefix appended identity", () => {
  for (const rows of [[...preview, {version:110,name:"recipient_member_verification"}], [...preview, {version:111,name:"recipient_member_verification"}]]) {
    assert.throws(() => validateMigrationHistory(rows), /Unsupported Core retirement preview migration history/);
  }
});

test("the applied SSO preview retains 115 on released and retirement-preview histories", () => {
  const ssoPreview = { version: 115, name: "shared_sso_schema" };
  const revocation = { version: 116, name: "certops_observed_revocation" };
  const releasedBase = ledger.filter((row) => row.version <= 114);
  const retirementBase = [...preview, ...appended.slice(0, 5)];
  for (const base of [releasedBase, retirementBase]) {
    const history = [...base, ssoPreview];
    const expected = [
      ...history, revocation, { version: 117, name: "auto_sync_creation_expiration" },
      ...independentAppends(118),
    ];
    for (let end = history.length; end <= expected.length; end++) {
      const rows = expected.slice(0, end);
      validateMigrationHistory(rows);
      const plan = composeMigrations(migrations, rows);
      assert.deepEqual(plan.map(({ version, name }) => ({ version, name })), expected);
      for (const entry of plan) assert.equal(entry.sql, migrations.find((item) => item.name === entry.name).sql);
    }
  }
});

function independentAppends(firstVersion) {
  return ledger.filter(({ version }) =>
    (version >= 115 && version <= 126 && version !== 122) ||
    [129, soloApproval?.version, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 150].includes(version))
    .map(({ name }, index) => ({ version: firstVersion + index, name }));
}

test("only the reviewed SSO preview prefix can claim the old SSO slot", () => {
  const releasedBase = ledger.filter((row) => row.version <= 114);
  for (const tail of [
    [{ version: 116, name: "shared_sso_schema" }],
    [{ version: 127, name: "shared_sso_schema" }],
    [{ version: 128, name: "shared_sso_schema" }],
    [{ version: 115, name: "shared_sso_schema" }, { version: 116, name: "auto_sync_creation_expiration" }],
    [{ version: 115, name: "shared_sso_schema" }, { version: 117, name: "certops_observed_revocation" }],
  ]) {
    assert.throws(() => validateMigrationHistory([...releasedBase, ...tail]), /Unsupported Core/);
  }
  assert.throws(() => validateMigrationHistory([
    ...releasedBase.filter((row) => row.version !== 113),
    { version: 115, name: "shared_sso_schema" },
  ]), /Unsupported Core/);
});

test("canonical Store migrations keep 115 and never satisfy SSO", () => {
  const store = { version: 115, name: "store_issuance_explicit_renewal_consent" };
  const { validateMigrationReservations } = require("../../apps/api/migrations/migration-reservations.cjs");
  validateMigrationReservations(migrations);
  const reallocatedSso = migrations.filter((entry) => entry.name !== store.name).map((entry) =>
    entry.name === "shared_sso_schema" ? { ...entry, version: 115 } : entry);
  assert.throws(() => validateMigrationReservations(reallocatedSso), /Conflicting canonical/);
  const base = [...ledger.filter((row) => row.version <= 114), store];
  const plan = composeMigrations(migrations, base);
  assert.deepEqual(plan.map(({ version, name }) => ({ version, name })), ledger);
  assert.deepEqual(composeMigrations(migrations, plan), plan);
});

test("the later SSO preview preserves sparse 127 and shifted retirement 116", () => {
  const expiration = "auto_sync_creation_expiration";
  const standard = [...ledger.filter((row) => row.version <= 114 || row.version === 122),
    { version: 127, name: "shared_sso_schema" }];
  const retirement = [...preview, ...appended.slice(0, 5), { version: 115, name: "certops_observed_revocation" },
    { version: 116, name: "shared_sso_schema" }];
  for (const [history, version] of [[standard, 128], [retirement, 117]]) {
    const upgraded = [...history, { version, name: expiration }, ...independentAppends(version + 1)];
    for (let end = history.length; end <= upgraded.length; end++) {
      const rows = upgraded.slice(0, end);
      validateMigrationHistory(rows);
      const plan = composeMigrations(migrations, rows);
      assert.deepEqual(plan.map(({ version, name }) => ({ version, name })), upgraded);
      for (const entry of plan) assert.equal(entry.sql, migrations.find((item) => item.name === entry.name).sql);
    }
  }
  assert.throws(() => validateMigrationHistory([
    ...standard.filter((row) => row.version !== 113),
  ]), /Unsupported Core/);
});

test("an applied SSO row requires a registered SSO migration", () => {
  const registry = migrations.filter(({ name }) => name !== "shared_sso_schema");
  const base = ledger.filter(({ version }) => version <= 114);
  assert.throws(() => composeMigrations(registry, [...base, { version: 115, name: "shared_sso_schema" }]),
    /Unsupported Core migration history: unknown extension shared_sso_schema/);
});
