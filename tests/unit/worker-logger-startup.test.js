"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const loggerUrl = pathToFileURL(
  path.resolve(__dirname, "../../apps/worker/src/logger.js"),
).href;

describe("worker logger startup", () => {
  // Scripts that load only the logger may use stdout for their result. Loading
  // db.js would print there and fill in database settings from the root .env.
  it("prints nothing and leaves the environment alone when it is loaded", () => {
    const { SystemRoot = "" } = process.env;
    const script = `
      const before = { ...process.env };
      await import(${JSON.stringify(loggerUrl)});
      const changed = Object.keys(process.env).filter(
        (name) => process.env[name] !== before[name],
      );
      console.log(JSON.stringify(changed));
    `;
    const stdout = execFileSync(
      process.execPath,
      ["--input-type=module", "--eval", script],
      { encoding: "utf8", env: { NODE_ENV: "production", SystemRoot } },
    );
    assert.equal(stdout, "[]\n");
  });
});
