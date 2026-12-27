"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const recover = "recover-workspace-admin";
const report = "workspace-access-report";
const formerAdminReport = "former-system-admin-access";

function runWithFailure(command, code) {
  // Run the CLI as the main module. Only the checked-out database client is
  // simulated. A connection loss raises an event as well as failing a query.
  const setup = `
    const { EventEmitter } = require("node:events");
    const { pool } = require("./db/database");
    const client = new EventEmitter();
    const error = Object.assign(new Error("private connection details"), { code: process.env.TEST_ERROR });
    client.query = async sql => {
      if (sql.startsWith("BEGIN") || sql === "ROLLBACK") return;
      if (error.code === "57P01") queueMicrotask(() => client.emit("error", error));
      throw error;
    };
    client.release = (failure) => {
      if (error.code === "57P01" && failure !== error) throw new Error("broken client returned to pool");
      if (client.listenerCount("error") !== 0) throw new Error("client listener leaked");
    };
    pool.connect = async () => client;
    require("node:module").runMain();
  `;
  const cwd = path.resolve(__dirname, "../../apps/api");
  const args = command !== recover ? [] : [
    "--workspace", "00000000-0000-4000-8000-000000000001", "--user", "1", "--reason", "No owner after upgrade",
  ];
  const result = spawnSync(process.execPath, ["-e", setup, path.join(cwd, "scripts", command + ".js"), ...args], {
    cwd,
    env: { ...process.env, NODE_ENV: "test", TEST_ERROR: code },
    encoding: "utf8",
    timeout: 15000,
  });
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, "");
  return result.stderr.trim();
}

test("a disconnected recovery client reports how to check the result without disclosing connection details", () => {
  assert.equal(runWithFailure(recover, "57P01"),
    "Workspace admin recovery failed (57P01). Check the workspace members before you try again.");
});

test("a disconnected report client returns a single error and no partial JSON", () => {
  assert.equal(runWithFailure(report, "57P01"),
    "Workspace access report failed (57P01). Nothing was changed.");
});

test("a disconnected former system admin report returns a single error and no partial JSON", () => {
  assert.equal(runWithFailure(formerAdminReport, "57P01"),
    "Former system admin report failed (57P01). Nothing was changed.");
});

for (const code of ["55P03", "40P01"]) {
  test(`workspace recovery advises retry after a lock conflict (${code})`, () => {
    assert.equal(runWithFailure(recover, code), `${code}: The workspace is busy. Nothing was changed. Try again.`);
  });
}
