"use strict";

const assert = require("node:assert/strict");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");

const SQL = `
  SELECT current_setting('transaction_read_only')::boolean AS read_only,
    certops_paused, certops_distribution_authorization_revision::text AS revision,
    NOT EXISTS (SELECT 1 FROM certificate_jobs WHERE workspace_id = workspaces.id) AS no_jobs,
    NOT EXISTS (SELECT 1 FROM certificate_enrollments WHERE workspace_id = workspaces.id) AS no_enrollments
  FROM workspaces WHERE id = $1
`;

// The reviewed controller supplies a read-only connection to its own lab DB.
// A fresh dedicated workspace starts paused and empty. The authorization epoch
// changes on any pause transition, even if it is switched back before readback.
function createStoreCalibrationIssuanceCheck({ workspaceId, readOnlyPool, binding }) {
  binding = normalizeBinding(binding);
  assert.match(workspaceId, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  assert.equal(typeof readOnlyPool.query, "function");
  let original;

  async function read(scope, signal) {
    assert.deepEqual(scope, binding);
    const { rows } = await beforeAbort(signal, () => readOnlyPool.query(SQL, [workspaceId]));
    assert.equal(rows.length, 1, "Original calibration workspace required");
    const { read_only: readOnly, certops_paused: paused, no_jobs: noJobs, no_enrollments: noEnrollments, revision } = rows[0];
    assert.equal(readOnly, true, "The calibration database connection must be read-only");
    assert.deepEqual({ paused, noJobs, noEnrollments }, { paused: true, noJobs: true, noEnrollments: true },
      "Calibration requires a paused, empty workspace on the original lab controller");
    assert.match(revision, /^(0|[1-9][0-9]*)$/);
    if (original === undefined) original = revision;
    assert.equal(revision, original, "The original calibration workspace authorization changed");
    return true;
  }

  return {
    beforeInstall: ({ signal }) => read(binding, signal),
    verifyIssuanceDisabled({ phase, binding: scope, signal }) {
      assert.ok(phase === "before" || phase === "after");
      assert.notEqual(original, undefined, "Original pause must be verified before installation");
      return read(scope, signal);
    },
  };
}

module.exports = { createStoreCalibrationIssuanceCheck };
