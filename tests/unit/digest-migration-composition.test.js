"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { migrations } = require("../../apps/api/migrations/migrate");
const { composeMigrations } = require("../../apps/api/migrations/compose-migrations");

const released = migrations.filter(({ version }) => version <= 129);
const solo = migrations.find(({ name }) => name === "certops_solo_approval_authority") ??
  { version: 134, name: "certops_solo_approval_authority", sql: "SELECT 1" };
const digest = migrations.find(({ name }) => name === "workspace_weekly_digest_day");
const selected = [...released, solo, digest];
const identity = ({ version, name }) => ({ version, name });
const identities = (rows) => rows.map(identity);
const through114 = released.filter(({ version }) => version <= 114);
const retirementPreview = [
  ...released.filter(({ version }) => version <= 108),
  { version: 109, name: "certops_retirement_dossiers" },
];
const rotationPreview = [
  ...released.filter(({ version }) => version <= 85 || (version >= 92 && version <= 95) ||
    (version >= 98 && version <= 111)),
  { version: 112, name: "agent_credential_rotations" },
  { version: 113, name: "agent_credential_rotation_ack" },
];

const earlierMcp = ["operator_connections", "operator_enrollment_grants", "operator_action_requests"]
  .map((name, index) => ({ version: 94 + index, name }));
const earlierRotationRegistry = released.filter(({ version, name }) =>
  version < 125 && !(version >= 115 && version <= 121) &&
  !["certops_retirement_dossiers", "certops_material_reconciliation",
    "distribution_pagerduty_recovery", "certops_observed_revocation"].includes(name));
const mcpPreview = composeMigrations(earlierRotationRegistry, [
  ...released.filter(({ version }) => version <= 85 || version === 92 || version === 93),
  ...earlierMcp,
]);
const mcpRetirementPreview = composeMigrations(
  released.filter(({ version }) => version < 127 && !(version >= 115 && version <= 121) && version !== 125 && version !== 126),
  mcpPreview,
);

const cases = [
  { label: "released Core", existing: released, first: 134, second: 136, canonical: true },
  { label: "MCP and retirement preview", existing: mcpRetirementPreview, first: 136, second: 137 },
  { label: "retirement preview", existing: retirementPreview, first: 130, second: 131 },
  { label: "sparse SSO preview", existing: [...through114, released.find(({ version }) => version === 122),
    { version: 127, name: "shared_sso_schema" }], first: 141, second: 142 },
  { label: "shifted SSO preview", existing: [...through114, { version: 115, name: "shared_sso_schema" }],
    first: 130, second: 131 },
  { label: "rotation preview", existing: rotationPreview, first: 138, second: 139 },
];

for (const { label, existing, first, second, canonical } of cases) {
  test(label + " upgrades through the selected migrations and preserves a separately applied preview", () => {
    for (const firstPreview of [null, solo, digest]) {
      const initial = firstPreview ? composeMigrations([...released, firstPreview], existing) : existing;
      const plan = composeMigrations(selected, initial);
      assert.deepEqual(identities(plan.filter((row) => initial.some(({ name }) => name === row.name))), identities(initial));
      const [firstName, secondName] = firstPreview === digest && !canonical ?
        [digest.name, solo.name] : [solo.name, digest.name];
      assert.deepEqual(identities(plan.filter(({ name }) => name === digest.name || name === solo.name)), [
        { version: first, name: firstName },
        { version: second, name: secondName },
      ]);
      assert.deepEqual(composeMigrations(selected, plan), plan);

      const future = [...selected, { version: 137, name: "future_migration", sql: "SELECT 1" }];
      const continued = composeMigrations(future, plan);
      assert.deepEqual(continued.filter(({ name }) => name !== "future_migration"), plan);
      assert.deepEqual(composeMigrations(future, continued), continued);

      const forgedGap = plan.map((row) => row.version === second ? { ...row, version: second + 1 } : row);
      const duplicate = [...plan, { ...plan.at(-1), version: second + 1 }];
      assert.throws(() => composeMigrations(selected, forgedGap), /Unsupported Core.*migration history/);
      assert.throws(() => composeMigrations(selected, duplicate), /duplicate entries/);
    }
  });
}

test("the earlier solo-only MCP preview keeps its recorded authority migration among the historical rows", () => {
  const plan = composeMigrations(released, mcpPreview);
  const applied = plan.flatMap((row) => row.version === 120 ? [row, { ...solo, version: 121 }] :
    [{ ...row, version: row.version > 120 ? row.version + 1 : row.version }]);
  const upgraded = composeMigrations(selected, applied);
  assert.deepEqual(upgraded.slice(0, -1), applied);
  assert.deepEqual(identity(upgraded.at(-1)), { version: 137, name: digest.name });
  assert.deepEqual(composeMigrations(selected, upgraded), upgraded);
});

test("the digest-first preview does not reorder a third migration in the reserved band", () => {
  const digestFirst = composeMigrations([...released, digest], retirementPreview);
  const authorization = { version: 135, name: "certops_workspace_policy_job_authorization", sql: "SELECT 1" };
  assert.throws(
    () => composeMigrations([...selected, authorization], digestFirst),
    /Unsupported Core retirement preview migration history/,
  );
});
