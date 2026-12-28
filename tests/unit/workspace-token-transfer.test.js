"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");

const {
  buildContactGroupTransferMap,
  remapJoinRows,
  transferTokenAssociations,
} = require(
  path.resolve(
    __dirname,
    "../../apps/api/services/workspaceTokenTransfer.js",
  ),
);

describe("workspace token transfer contact-group remap", () => {
  it("keeps an id that already exists in the destination", () => {
    const { map, unmatched } = buildContactGroupTransferMap(
      [{ id: "ops", name: "Ops" }],
      [{ id: "ops", name: "Operations" }],
    );
    assert.equal(map.get("ops"), "ops");
    assert.deepEqual(unmatched, []);
  });

  it("remaps by case-insensitive name when ids differ", () => {
    const { map, unmatched } = buildContactGroupTransferMap(
      [{ id: "src-ops", name: "On-call" }],
      [{ id: "dest-ops", name: "on-call" }],
    );
    assert.equal(map.get("src-ops"), "dest-ops");
    assert.deepEqual(unmatched, []);
  });

  it("records unmatched source groups", () => {
    const { map, unmatched } = buildContactGroupTransferMap(
      [{ id: "only-src", name: "Secret" }],
      [{ id: "other", name: "Public" }],
    );
    assert.equal(map.size, 0);
    assert.deepEqual(unmatched, [{ id: "only-src", name: "Secret" }]);
  });

  it("rejects the entire selection and identifies only expiry records in the source", async () => {
    const queries = [];
    const client = {
      query(sql, values) {
        queries.push(sql);
        if (queries.length === 1) {
          assert.match(sql, /FROM users .*FOR KEY SHARE/);
          assert.deepEqual(values, ["destination"]);
          return { rows: [{ id: "owner" }] };
        }
        if (queries.length === 2) {
          assert.match(sql, /FROM workspaces\s+WHERE .*ORDER BY id FOR UPDATE/);
          assert.deepEqual(values, [["source", "destination"], "destination"]);
          return { rows: [
            { id: "source", created_by: "other", destination: false },
            { id: "destination", created_by: "owner", destination: true },
          ] };
        }
        assert.match(sql, /SELECT DISTINCT inventory_token_id FROM workspace_automation_tokens/);
        assert.deepEqual(values, ["source", [1, 2, 3]]);
        return { rowCount: 2, rows: [{ inventory_token_id: 1 }, { inventory_token_id: 3 }] };
      },
    };
    await assert.rejects(transferTokenAssociations(client, {
      tokenIds: [1, 2, 3], fromWorkspaceId: "source", toWorkspaceId: "destination",
    }), { code: "TRANSFER_CONFLICT", status: 409, details: [
      { code: "AUTOMATION_TOKEN_EXPIRY", tokenId: 1 },
      { code: "AUTOMATION_TOKEN_EXPIRY", tokenId: 3 },
    ] });
    assert.equal(queries.length, 3);
  });

  it("refuses the transfer before moving tokens if the destination owner changed", async () => {
    const queries = [];
    const client = {
      query(sql) {
        queries.push(sql);
        if (queries.length === 1) {
          assert.match(sql, /FOR KEY SHARE/);
          return { rows: [{ id: "previous" }] };
        }
        assert.match(sql, /ORDER BY id FOR UPDATE/);
        return { rows: [{ id: "destination", created_by: "current", destination: true }] };
      },
    };
    await assert.rejects(transferTokenAssociations(client, {
      tokenIds: [1], fromWorkspaceId: "source", toWorkspaceId: "destination",
    }), { code: "TRANSFER_CONFLICT", status: 409, message: /destination workspace owner changed/ });
    assert.equal(queries.length, 2);
  });

  it("drops join rows whose group cannot be remapped", () => {
    const idMap = new Map([["ops", "ops"]]);
    const { remapped, dropped } = remapJoinRows(
      [
        { token_id: 1, contact_group_id: "ops" },
        { token_id: 1, contact_group_id: "gone" },
      ],
      idMap,
    );
    assert.deepEqual(remapped, [{ token_id: 1, contact_group_id: "ops" }]);
    assert.deepEqual(dropped, [{ token_id: 1, contact_group_id: "gone" }]);
  });
});
