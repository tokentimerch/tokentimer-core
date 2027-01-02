"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { detachAutoSyncLinksForTransfer } = require("../../apps/api/services/workspaceTokenTransfer");

// Answers the schema check with `present`; every later statement returns no rows.
function fakeClient(present) {
  const statements = [];
  return {
    statements,
    query: async (sql) => {
      statements.push(sql);
      if (statements.length === 1) return { rows: [{ present }] };
      return { rows: [] };
    },
  };
}

const args = { tokenIds: [1, 2], fromWorkspaceId: "a", toWorkspaceId: "b" };

test("transfers skip auto-sync cleanup when the auto-sync tables are absent (Cloud)", async () => {
  const client = fakeClient(false);
  await detachAutoSyncLinksForTransfer(client, args);
  assert.equal(client.statements.length, 1, "only the schema check runs");
  assert.match(client.statements[0], /to_regclass\('auto_sync_token_links'\)/);
});

test("transfers lock the moved tokens by id before touching their links", async () => {
  const client = fakeClient(true);
  await detachAutoSyncLinksForTransfer(client, args);
  assert.equal(client.statements.length, 2, "no locked tokens stops after the token lock");
  assert.match(client.statements[1], /FROM tokens[\s\S]*ORDER BY id FOR UPDATE/);
});
