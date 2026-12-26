"use strict";

const { describe, it, before, after, afterEach } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const path = require("node:path");
const { pathToFileURL } = require("node:url");

const worker = path.join(__dirname, "..", "..", "apps", "worker", "src");
const load = (file) => import(pathToFileURL(path.join(worker, file)).href);
const silent = { info() {}, warn() {}, error() {} };
const settle = () => new Promise((resolve) => setImmediate(resolve));

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

function connection(query = async () => ({ rows: [] })) {
  return Object.assign(new EventEmitter(), {
    query, released: [], release(destroy) { this.released.push(destroy); },
  });
}

describe("Auto-sync request listener", () => {
  let startAutoSyncRequestListener;
  let finishAutoSyncRun;
  let pool;
  const listeners = [];

  before(async () => {
    ({ startAutoSyncRequestListener } = await load("auto-sync-requests.js"));
    ({ finishAutoSyncRun } = await load("shared/autoSyncRuns.js"));
    ({ pool } = await load("db.js"));
  });
  // A failed assertion must not leave a timer that keeps the process open.
  afterEach(() => Promise.all(listeners.splice(0).map((item) => item.stop({ timeoutMs: 0 }))));
  after(() => pool.end());

  function start(options) {
    const listener = startAutoSyncRequestListener({
      push: async () => {}, log: silent, sweepIntervalMs: 60_000, ...options,
    });
    listeners.push(listener);
    return listener;
  }

  it("keeps connection and claim codes without logging database or provider text", async () => {
    const client = connection();
    const events = [];
    const record = (...args) => events.push(args);
    const failure = (code) => Object.assign(new Error("private provider response"), { code });
    const listener = start({
      connect: async () => client,
      claim: async () => { throw failure("57P01"); },
      log: { ...silent, warn: record, error: record },
    });
    await listener.ready;
    await settle();
    client.emit("error", failure("ECONNRESET"));
    assert.deepEqual(events, [
      ["Could not claim requested auto-sync runs", { errorCode: "57P01" }],
      ["Auto-sync request listener disconnected", { errorCode: "ECONNRESET" }],
    ]);
  });

  it("does not treat arbitrary text as a diagnostic code", async () => {
    const warnings = [];
    const listener = start({
      connect: async () => {
        throw Object.assign(new Error("database connection string"), { code: "private provider response" });
      },
      log: { ...silent, warn: (...args) => warnings.push(args) },
    });
    await listener.ready;
    assert.equal(warnings.length, 1);
    assert.doesNotMatch(JSON.stringify(warnings), /database connection string|private provider response/);
  });

  it("runs five requests at once and takes the next one when a run ends", async () => {
    const waiting = Array.from({ length: 7 }, (_, index) => ({ runId: `run-${index}` }));
    const running = new Map();
    const limits = [];
    const listener = start({
      connect: async () => connection(),
      claim: async (limit) => { limits.push(limit); return waiting.splice(0, limit); },
      execute: (config) => {
        const run = deferred();
        running.set(config.runId, run);
        return run.promise;
      },
    });
    await listener.ready;
    await settle();
    assert.equal(limits[0], 5);
    assert.deepEqual([...running.keys()], ["run-0", "run-1", "run-2", "run-3", "run-4"]);

    running.get("run-2").resolve([]);
    await settle();
    await settle();
    assert.equal(running.has("run-5"), true);
    assert.equal(running.has("run-6"), false);
    assert.equal(listener.activeRuns.size, 5);

    const stopped = listener.stop();
    for (const run of running.values()) run.resolve([]);
    await stopped;
  });

  it("claims again for a notification received during a claim", async () => {
    const client = connection();
    const first = deferred();
    let claims = 0;
    const listener = start({
      connect: async () => client,
      claim: async () => { claims += 1; if (claims === 1) await first.promise; return []; },
    });
    await listener.ready;
    client.emit("notification", {});
    client.emit("notification", {});
    first.resolve();
    await settle();
    assert.equal(claims, 2);
    await listener.stop();
  });

  it("replaces a connection that no longer answers", async (t) => {
    t.mock.timers.enable({ apis: ["setInterval", "setTimeout"] });
    const dead = connection((sql) => sql === "SELECT 1"
      ? new Promise(() => {}) : Promise.resolve({ rows: [] }));
    const clients = [dead, connection()];
    const ready = [];
    let connects = 0;
    const listener = start({
      connect: async () => clients[connects++], claim: async () => [], onReady: (value) => ready.push(value),
      sweepIntervalMs: 10_000, reconnectDelayMs: 5_000,
    });
    await listener.ready;
    t.mock.timers.tick(10_000);
    await settle();
    assert.deepEqual(dead.released, [], "one unanswered check is not a loss yet");
    assert.deepEqual(ready, [true]);
    t.mock.timers.tick(10_000);
    assert.deepEqual(dead.released, [true]);
    assert.deepEqual(ready, [true, false], "not ready without a connection");
    t.mock.timers.tick(5_000);
    await settle();
    assert.equal(connects, 2);
    assert.deepEqual(ready, [true, false, true]);
    await listener.stop();
  });

  it("waits for active runs before it stops", async () => {
    const run = deferred();
    const waiting = [{ runId: "run-1" }];
    const listener = start({
      connect: async () => connection(),
      claim: async (limit) => waiting.splice(0, limit),
      execute: () => run.promise,
    });
    await listener.ready;
    await settle();
    assert.equal(listener.activeRuns.size, 1);
    let stopped = false;
    const stopping = listener.stop().then(() => { stopped = true; });
    await settle();
    await settle();
    assert.equal(stopped, false);
    run.resolve([]);
    await stopping;
    assert.equal(stopped, true);
  });

  for (const requested of [true, false]) {
    it(`${requested ? "wakes the listener" : "stays silent"} when a run ends ${requested ? "with" : "without"} a waiting request`, async () => {
      const notified = [];
      const client = { query: async (sql, values) => {
        if (sql.includes("pg_notify")) notified.push(values);
        if (sql.startsWith("SELECT frequency")) {
          return { rows: [{ frequency: "daily", schedule_time: "09:00", schedule_tz: "UTC" }] };
        }
        return { rows: sql.includes("RETURNING pending_manual_run")
          ? [{ pending_manual_run: requested }] : [] };
      } };
      await finishAutoSyncRun(client, { id: "config", runId: "run" }, { status: "success" });
      assert.deepEqual(notified, requested ? [["auto_sync_manual_run"]] : []);
    });
  }
});
