"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const source = (file) =>
  pathToFileURL(path.resolve(__dirname, "../../apps/worker/src", file)).href;

const SECRET = "https://user:hunter2@hooks.example.test/T0/B0/key?sig=abc";

async function describeFailure(failure) {
  const { failureMetadata } = await import(source("failure-metadata.js"));
  return failureMetadata(failure);
}

function errorWith(properties, message = `Request to ${SECRET} failed`) {
  return Object.assign(new Error(message), properties);
}

describe("worker failure metadata", () => {
  for (const [name, properties, expected] of [
    ["PostgreSQL", { code: "28P01" }, { errorCode: "28P01" }],
    ["Node.js", { code: "ENOTFOUND" }, { errorCode: "ENOTFOUND" }],
    ["TLS", { code: "CERT_HAS_EXPIRED" }, { errorCode: "CERT_HAS_EXPIRED" }],
    ["fetch", { cause: { code: "ECONNRESET" } }, { errorCode: "ECONNRESET" }],
    [
      "SMTP network",
      { code: "ESOCKET", originalCode: "DEPTH_ZERO_SELF_SIGNED_CERT" },
      { errorCode: "DEPTH_ZERO_SELF_SIGNED_CERT" },
    ],
    [
      "webhook network",
      { code: "WEBHOOK_UNREACHABLE", causeCode: "CERT_HAS_EXPIRED" },
      { errorCode: "CERT_HAS_EXPIRED" },
    ],
    [
      "SMTP response",
      { code: "EAUTH", responseCode: 535 },
      { errorCode: "EAUTH", statusCode: 535 },
    ],
  ]) {
    it(`names a ${name} failure without its message`, async () => {
      const metadata = await describeFailure(errorWith(properties));
      assert.deepEqual(metadata, { errorType: "Error", ...expected });
    });
  }

  for (const file of [
    "delivery-worker.js",
    "queue-manager.js",
    "endpoint-check-worker.js",
    "weekly-digest.js",
    "weekly-digest-runner.js",
    "runner.js",
    "notify/email.js",
    "notify/webhooks.js",
    "notify/whatsapp.js",
    "shared/opNotifications.js",
  ]) {
    it(`${file} logs no raw error message or URL`, () => {
      const code = readFileSync(
        path.resolve(__dirname, "../../apps/worker/src", file),
        "utf8",
      );
      const calls = code.match(/\b(?:logger|log)\.\w+\([\s\S]*?\);/g);
      assert.ok(calls.length > 0);
      for (const call of calls) {
        // Startup errors are the runner's own text about an invalid setting.
        if (call.includes("worker-runner-start-failure")) continue;
        assert.doesNotMatch(call, /\.(?:message|stack)\b|\burl\b(?!\.hostname)/);
      }
    });
  }

  it("keeps the code and status of a rejected provider result only", async () => {
    assert.deepEqual(
      await describeFailure({
        success: false,
        status: 410,
        code: "WEBHOOK_PROVIDER_REJECTED",
        error: SECRET,
        providerError: { detail: SECRET },
      }),
      { errorCode: "WEBHOOK_PROVIDER_REJECTED", statusCode: 410 },
    );
  });

  it("ignores codes that carry free text", async () => {
    for (const code of [SECRET, "Invalid key", "x".repeat(80), {}, null]) {
      assert.deepEqual(await describeFailure({ code }), {});
    }
  });

  it("accepts a missing or unusual failure", async () => {
    for (const failure of [undefined, null, "text", 42]) {
      assert.deepEqual(await describeFailure(failure), {});
    }
  });

  it("points to the worker line and not to a line written in the message", async () => {
    const error = new TypeError(
      "boom\n    at leak (file:///app/apps/worker/src/hunter2.js:1:1)",
    );
    error.stack = `TypeError: ${error.message}
    at Pool.query (/app/node_modules/.pnpm/pg@8/node_modules/pg/apps/lib.js:4:2)
    at async sendDue (file:///app/apps/worker/src/delivery-worker.js:120:7)`;
    assert.deepEqual(await describeFailure(error), {
      errorType: "TypeError",
      location: "apps/worker/src/delivery-worker.js:120",
    });

    error.message = "changed after the stack was recorded";
    assert.deepEqual(await describeFailure(error), { errorType: "TypeError" });
  });

  it("logs the cause of a failed run without its message", () => {
    const script = `
      const { runWorkerJob } = await import(${JSON.stringify(source("logger.js"))});
      const error = Object.assign(new Error(${JSON.stringify(SECRET)}), { code: "42P01" });
      await runWorkerJob("alert-delivery", async () => { throw error; }).catch(() => {});
    `;
    const { SystemRoot = "" } = process.env;
    const stdout = execFileSync(
      process.execPath,
      ["--input-type=module", "--eval", script],
      { encoding: "utf8", env: { NODE_ENV: "production", SystemRoot } },
    );
    const [started, failed] = stdout.trim().split("\n").map(JSON.parse);
    assert.equal(failed.message, "Worker run failed");
    assert.equal(failed.level, "error");
    assert.equal(failed.errorCode, "42P01");
    assert.equal(failed.errorType, "Error");
    assert.equal(failed.runId, started.runId);
    assert.doesNotMatch(stdout, /hunter2|hooks\.example/);
  });
});
