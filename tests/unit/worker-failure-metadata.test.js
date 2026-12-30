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

  it("retains the alert ID on successful manual channel retries", () => {
    const api = readFileSync(path.resolve(__dirname, "../../apps/api/index.js"), "utf8");
    assert.match(api, /logger\.info\("Alert channel retry queued",\s*\{\s*alertId,\s*workspaceId,\s*channel\s*\}\)/);
  });

  it("classifies fixed driver errors only at connection time", async () => {
    const { recordConnectionFailure } = await import(source("failure-metadata.js"));
    for (const [text, expected] of [
      ["Connection terminated due to connection timeout", "DB_CONNECTION_TIMEOUT"],
      ["timeout expired", "DB_CONNECTION_TIMEOUT"],
      ["timeout exceeded when trying to connect", "DB_CONNECTION_TIMEOUT"],
      ["Connection terminated unexpectedly", "DB_CONNECTION_LOST"],
      ["Connection terminated", "DB_CONNECTION_LOST"],
      ["SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a string", "DB_PASSWORD_REQUIRED"],
      ["SASL: SCRAM-SERVER-FIRST-MESSAGE: client password must be a non-empty string", "DB_PASSWORD_REQUIRED"],
      ["The server does not support SSL connections", "DB_TLS_UNSUPPORTED"],
      ["Connection terminated " + SECRET, undefined],
    ]) {
      const error = new Error(text);
      assert.equal((await describeFailure(error)).failureCode, undefined);
      recordConnectionFailure(error);
      const meta = await describeFailure(error);
      assert.equal(meta.failureCode, expected);
      assert.equal(JSON.stringify(meta).includes(SECRET), false);
    }
    const auth = errorWith({ code: "28P01" }, "Connection terminated");
    recordConnectionFailure(auth);
    assert.deepEqual(await describeFailure(auth), { errorType: "Error", errorCode: "28P01" });
  });

  function workerLogs(script, env = {}) {
    const { SystemRoot = "" } = process.env;
    const stdout = execFileSync(process.execPath, ["--input-type=module", "--eval", `
      const { pool } = await import(${JSON.stringify(source("db.js"))});
      const { runWorkerJob } = await import(${JSON.stringify(source("logger.js"))});
      ${script}
      await pool.end();
    `], { encoding: "utf8", env: { NODE_ENV: "production", SystemRoot, ...env } });
    assert.doesNotMatch(stdout, /example\.test|hunter2|1202555|\*{3}0107/);
    return stdout.split("\n").filter(line => line.startsWith("{")).map(JSON.parse);
  }

  it("never assigns a pooled connection error to the active run", () => {
    const lines = workerLogs(`
      const { EventEmitter } = await import("node:events");
      const client = new EventEmitter();
      await runWorkerJob("first", async () => {
        pool.emit("connect", client);
        await runWorkerJob("second", async () => {
          client.emit("error", Object.assign(new Error("closed"), { code: "57P01" }));
          await new Promise(resolve => setImmediate(resolve));
        });
      });
    `);
    const lost = lines.find(e => e.message === "PostgreSQL connection lost");
    assert.equal(lost.code, "57P01");
    assert.equal(lost.runId, undefined);
    assert.equal(lost.worker, undefined);
    const finished = lines.filter(e => e.message === "Worker run finished");
    assert.deepEqual(finished.map(e => e.worker), ["second", "first"]);
    assert.notEqual(finished[0].runId, finished[1].runId);
  });

  it("records only opaque delivery references and codes as queryable fields", () => {
    const lines = workerLogs(`
      const { sendWhatsApp, setWhatsAppHttpPostOverride } = await import(${JSON.stringify(source("notify/whatsapp.js"))});
      const { sendEmailNotification, getTransporter } = await import(${JSON.stringify(source("notify/email.js"))});
      pool.query = async () => ({ rows: [] });
      const secret = ${JSON.stringify(SECRET)};
      setWhatsAppHttpPostOverride(async () => ({ status: 400, data: { code: 63016, message: secret } }));
      getTransporter().verify = async () => {
        throw Object.assign(new Error(secret), { code: "EAUTH", responseCode: 535 });
      };
      await runWorkerJob("fixture", async () => {
        const send = logRef => sendWhatsApp({
          to: "+12025550107", body: secret, idempotencyKey: secret, logRef,
        });
        await send({ alertId: 101, ignored: secret, notificationId: secret });
        await send({ alertId: "102" });
        await sendEmailNotification({ to: "secret@example.test", text: secret, logRef: { digestRecipientId: "103" } });
        await sendEmailNotification({ to: "secret@example.test", text: secret, logRef: { notificationId: "104" } });
        await send({ alertId: secret });
      });
    `, {
      SMTP_HOST: "smtp.example.test", SMTP_PORT: "587", SMTP_USER: "sender@example.test", SMTP_PASS: "fixture",
      TWILIO_ACCOUNT_SID: "fixture", TWILIO_AUTH_TOKEN: "fixture", TWILIO_WHATSAPP_FROM: "+12025550108",
    });
    const failed = lines.filter(e => ["email-send-failed", "whatsapp-send-failed"].includes(e.message));
    assert.deepEqual(
      failed.map(e => [e.alertId ?? e.digestRecipientId ?? e.notificationId, e.errorCode, e.statusCode]),
      [[101, "63016", 400], ["102", "63016", 400], ["103", "EAUTH", 535], ["104", "EAUTH", 535], [undefined, "63016", 400]],
    );
    assert.ok(failed.every(e => e.runId && e.runId === failed[0].runId));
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
