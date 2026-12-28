"use strict";

const { it } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const dbUrl = pathToFileURL(
  path.join(__dirname, "..", "..", "apps", "worker", "src", "db.js"),
).href;

// Node stops the process on an "error" event without a handler.
it("keeps the worker running when PostgreSQL closes its connections", async () => {
  const { pool } = await import(dbUrl);
  const lost = Object.assign(new Error("terminating connection"), {
    code: "57P01",
  });
  const borrowed = new EventEmitter();
  pool.emit("connect", borrowed);

  assert.doesNotThrow(() => borrowed.emit("error", lost), "connection in use");
  assert.doesNotThrow(() => pool.emit("error", lost, borrowed), "idle connection");
  await pool.end();
});
