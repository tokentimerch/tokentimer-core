"use strict";

/**
 * The workspace access report suggests how to name a new owner. The suggestion
 * must match what recover-workspace-admin accepts: a replacement is refused
 * while the creator is unverified, and a deleted or missing creator does not
 * block it.
 */

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const { resolutionForWorkspaceWithoutAdmin } = require(
  path.resolve(__dirname, "../../apps/api/scripts/workspace-access-report.js"),
);

describe("workspace access report suggestions for a workspace without an admin", () => {
  it("asks for the creator's email verification when the creator is unverified", () => {
    assert.equal(
      resolutionForWorkspaceWithoutAdmin({ creator_state: "unverified", creator_role: null }),
      "verify_creator",
    );
  });

  it("lets an operator choose a new owner when the creator is deleted or missing", () => {
    for (const creator_state of ["deleted", "missing"]) {
      assert.equal(
        resolutionForWorkspaceWithoutAdmin({ creator_state, creator_role: null }),
        "choose_admin",
        creator_state,
      );
    }
  });

  it("keeps the active creator suggestions", () => {
    assert.equal(
      resolutionForWorkspaceWithoutAdmin({ creator_state: "active", creator_role: null }),
      "add_creator_membership",
    );
    assert.equal(
      resolutionForWorkspaceWithoutAdmin({ creator_state: "active", creator_role: "workspace_manager" }),
      "review_creator_role",
    );
  });
});
