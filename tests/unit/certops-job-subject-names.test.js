"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const { attachJobSubjectNames } = require(
  path.resolve(__dirname, "../../apps/api/services/certops/jobSubjectNames.js"),
);

const WORKSPACE = "00000000-0000-4000-8000-000000000001";
const id = (n) => `00000000-0000-4000-8000-0000000000${n}`;

function dbReturning(rows) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      return { rows };
    },
  };
}

describe("attachJobSubjectNames", () => {
  it("prefers the certificate the job was created for, then the current record", async () => {
    const db = dbReturning([
      { kind: "identity", id: id(11), name: "old.example.com" },
      { kind: "managed_certificate", id: id(21), name: "new.example.com" },
      { kind: "managed_certificate", id: id(22), name: "api.example.com" },
      { kind: "trust_anchor", id: id(31), name: "Corporate root" },
    ]);
    const named = await attachJobSubjectNames({
      db,
      workspaceId: WORKSPACE,
      jobs: [
        { subjectType: "managed_certificate", subjectId: id(21), certificateIdentityId: id(11) },
        { subjectType: "managed_certificate", subjectId: id(22).toUpperCase() },
        { subjectType: "trust_anchor", subjectId: id(31) },
        { subjectType: "managed_certificate", subjectId: id(23) },
      ],
    });
    assert.deepEqual(named.map((job) => job.subjectName), [
      "old.example.com",
      "api.example.com",
      "Corporate root",
      null,
    ]);
    // One query for the whole page, always limited to the workspace.
    assert.equal(db.calls.length, 1);
    assert.equal(db.calls[0].params[0], WORKSPACE);
    assert.equal(db.calls[0].sql.match(/workspace_id = \$1/g).length, 3);
  });

  it("never sends an id chosen by the caller to a uuid column", async () => {
    const db = dbReturning([]);
    const named = await attachJobSubjectNames({
      db,
      workspaceId: WORKSPACE,
      jobs: [
        { subjectType: "external", subjectId: "edge-lb-01" },
        { subjectType: "managed_certificate", subjectId: "not-a-uuid" },
        { subjectType: null, subjectId: null },
      ],
    });
    assert.equal(db.calls.length, 0);
    assert.deepEqual(named.map((job) => job.subjectName), [null, null, null]);
  });

  it("reads public names only, never a path, a source or an agent", async () => {
    const db = dbReturning([]);
    await attachJobSubjectNames({
      db,
      workspaceId: WORKSPACE,
      jobs: [{ subjectType: "managed_certificate", subjectId: id(21) }],
    });
    assert.doesNotMatch(db.calls[0].sql, /source_ref|key_reference|cert_path|public_metadata|agent/);
  });
});
