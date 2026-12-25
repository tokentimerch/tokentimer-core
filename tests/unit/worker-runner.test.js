"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("path");
const { pathToFileURL } = require("url");

const runnerPath = path.join(
  __dirname,
  "..",
  "..",
  "apps",
  "worker",
  "src",
  "runner.js",
);
const runnerUrl = pathToFileURL(
  runnerPath,
).href;

const silentLogger = {
  info() {},
  warn() {},
  error() {},
};

function delay(ms = 0) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("worker runner helpers", () => {
  it("parses positive interval values and uses defaults for unset values", async () => {
    const runner = await import(runnerUrl);

    assert.strictEqual(runner.parseIntervalMs(undefined, 123), 123);
    assert.strictEqual(runner.parseIntervalMs("", 123), 123);
    assert.strictEqual(
      runner.parseIntervalMs("60000", 123, "WORKER_TEST_INTERVAL_MS"),
      60000,
    );
    assert.throws(
      () => runner.parseIntervalMs("0", 123, "WORKER_TEST_INTERVAL_MS"),
      /WORKER_TEST_INTERVAL_MS must be a positive integer/,
    );
    assert.throws(
      () => runner.parseIntervalMs("abc", 123, "WORKER_TEST_INTERVAL_MS"),
      /WORKER_TEST_INTERVAL_MS must be a positive integer/,
    );
  });

  it("uses Kubernetes CronJob schedules as the default worker crons", async () => {
    const runner = await import(runnerUrl);

    assert.deepStrictEqual(runner.DEFAULT_WORKER_CRONS, {
      discovery: "*/5 * * * *",
      delivery: "1/5 * * * *",
      "auto-sync": "*/1 * * * *",
      "endpoint-check": "*/1 * * * *",
      "weekly-digest": "0 * * * *",
      certops: "*/1 * * * *",
    });

    assert.deepStrictEqual(
      Object.fromEntries(
        Object.entries(runner.workerDefinitions).map(([name, worker]) => [
          name,
          worker.defaultCron,
        ]),
      ),
      runner.DEFAULT_WORKER_CRONS,
    );
  });

  it("rejects impossible day-of-month and month combinations quickly", async () => {
    const runner = await import(runnerUrl);
    const startedAt = Date.now();

    assert.throws(
      () => runner.getNextCronRunAt("0 9 31 2 *", new Date(2026, 0, 1)),
      /cannot match any calendar date/,
    );
    assert.ok(Date.now() - startedAt < 100, "expected immediate validation failure");
  });

  it("allows weekday matches when the month cannot contain the requested day", async () => {
    const runner = await import(runnerUrl);

    assert.deepStrictEqual(
      runner.getNextCronRunAt("0 9 31 2 1", new Date(2026, 0, 31, 12, 0)),
      new Date(2026, 1, 2, 9, 0),
    );
  });

  it("allows Sunday aliases with an impossible day of month", async () => {
    const runner = await import(runnerUrl);

    for (const sunday of [0, 7]) {
      assert.deepStrictEqual(
        runner.getNextCronRunAt(`0 9 31 2 ${sunday}`, new Date(2026, 1, 1, 9, 0)),
        new Date(2026, 1, 8, 9, 0),
      );
    }
  });

  it("calculates next runs for the default cron expressions", async () => {
    const runner = await import(runnerUrl);
    const mondayMorning = new Date(2026, 5, 1, 8, 59, 0, 0);
    const mondayNine = new Date(2026, 5, 1, 9, 0, 0, 0);

    assert.deepStrictEqual(
      runner.getNextCronRunAt("*/5 * * * *", mondayNine),
      new Date(2026, 5, 1, 9, 5, 0, 0),
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("1/5 * * * *", mondayNine),
      new Date(2026, 5, 1, 9, 1, 0, 0),
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("1/5 * * * *", new Date(2026, 5, 1, 9, 1)),
      new Date(2026, 5, 1, 9, 6, 0, 0),
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("*/1 * * * *", new Date(2026, 5, 1, 9, 0, 30)),
      new Date(2026, 5, 1, 9, 1, 0, 0),
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("0 * * * *", mondayNine),
      new Date(2026, 5, 1, 10, 0, 0, 0),
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("0 9 * * 1", mondayMorning),
      mondayNine,
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("0 9 * * 1", mondayNine),
      new Date(2026, 5, 8, 9, 0, 0, 0),
    );
    const weekly = runner.workerDefinitions["weekly-digest"];
    assert.deepStrictEqual(
      runner.getNextCronRunAt(
        runner.getWorkerConfig(weekly, {}).cron,
        new Date(2026, 5, 2, 9, 15),
      ),
      new Date(2026, 5, 2, 10, 0),
    );
    const quarterHour = runner.getWorkerConfig(weekly, {
      WORKER_WEEKLY_DIGEST_CRON: "*/15 * * * *",
    });
    assert.deepStrictEqual(
      runner.getNextCronRunAt(quarterHour.cron, new Date(2026, 5, 2, 9, 15)),
      new Date(2026, 5, 2, 9, 30),
    );
    const custom = runner.getWorkerConfig(weekly, {
      WORKER_WEEKLY_DIGEST_CRON: "15 10 * * 2",
    });
    assert.deepStrictEqual(
      runner.getNextCronRunAt(custom.cron, mondayNine),
      new Date(2026, 5, 2, 10, 15, 0, 0),
    );
    assert.deepStrictEqual(
      runner.getNextCronRunAt("0 9 * * 7", new Date(2026, 5, 6, 12, 0)),
      new Date(2026, 5, 7, 9, 0, 0, 0),
    );
  });

  it("uses cron scheduling by default and supports explicit interval fallback", async () => {
    const runner = await import(runnerUrl);
    const discovery = runner.workerDefinitions.discovery;

    assert.deepStrictEqual(
      runner.getWorkerConfig(discovery, {
        WORKER_DISCOVERY_RUN_ON_START: "true",
      }),
      {
        mode: "cron",
        cronExpression: "*/5 * * * *",
        cron: runner.parseCronExpression("*/5 * * * *", "WORKER_DISCOVERY_CRON"),
        runOnStart: true,
      },
    );

    const intervalConfig = runner.getWorkerConfig(discovery, {
      WORKER_DISCOVERY_CRON: "interval",
      WORKER_DISCOVERY_INTERVAL_MS: "2500",
    });

    assert.strictEqual(intervalConfig.mode, "interval");
    assert.strictEqual(intervalConfig.intervalMs, 2500);
    assert.strictEqual(intervalConfig.runOnStart, true);
  });

  it("fails unknown worker names with a clear error", async () => {
    const runner = await import(runnerUrl);

    assert.throws(
      () => runner.resolveWorkerNames("not-a-worker"),
      /Unknown worker "not-a-worker"/,
    );
  });

  it("registers the certops maintenance worker with its own env config", async () => {
    const runner = await import(runnerUrl);
    const certops = runner.workerDefinitions.certops;

    assert.strictEqual(certops.name, "certops");
    assert.strictEqual(certops.label, "certops-maintenance");
    assert.strictEqual(certops.cronEnv, "WORKER_CERTOPS_CRON");
    assert.strictEqual(certops.intervalEnv, "WORKER_CERTOPS_INTERVAL_MS");
    assert.strictEqual(certops.runOnStartEnv, "WORKER_CERTOPS_RUN_ON_START");
    assert.strictEqual(certops.defaultIntervalMs, 60000);

    const cronConfig = runner.getWorkerConfig(certops, {});
    assert.strictEqual(cronConfig.mode, "cron");
    assert.strictEqual(cronConfig.cronExpression, "*/1 * * * *");
    assert.strictEqual(cronConfig.runOnStart, false);

    const intervalConfig = runner.getWorkerConfig(certops, {
      WORKER_CERTOPS_CRON: "interval",
      WORKER_CERTOPS_INTERVAL_MS: "45000",
      WORKER_CERTOPS_RUN_ON_START: "true",
    });
    assert.strictEqual(intervalConfig.mode, "interval");
    assert.strictEqual(intervalConfig.intervalMs, 45000);
    assert.strictEqual(intervalConfig.runOnStart, true);

    assert.strictEqual(
      runner.getWorkerConfig(certops, { WORKER_RUN_ON_START: "true" })
        .runOnStart,
      false,
      "certops must not inherit the global run-on-start flag",
    );
  });

  it("treats an empty per-worker run-on-start value as unset", async () => {
    const runner = await import(runnerUrl);
    const discovery = runner.workerDefinitions.discovery;

    // Compose renders an unset passthrough as "". That empty value must not
    // mask the global flag, otherwise adding the passthrough would silently
    // disable run-on-start for operators who only set WORKER_RUN_ON_START.
    assert.strictEqual(
      runner.getWorkerConfig(discovery, {
        WORKER_DISCOVERY_RUN_ON_START: "",
        WORKER_RUN_ON_START: "true",
      }).runOnStart,
      true,
      "an empty per-worker value must fall through to WORKER_RUN_ON_START",
    );

    // An explicit per-worker value still wins over the global.
    assert.strictEqual(
      runner.getWorkerConfig(discovery, {
        WORKER_DISCOVERY_RUN_ON_START: "false",
        WORKER_RUN_ON_START: "true",
      }).runOnStart,
      false,
    );
  });

  it("keeps weekly digest from inheriting global run-on-start", async () => {
    const runner = await import(runnerUrl);
    const weeklyDigest = runner.workerDefinitions["weekly-digest"];

    assert.strictEqual(
      runner.getWorkerConfig(weeklyDigest, {}).runOnStart,
      false,
    );

    assert.strictEqual(
      runner.getWorkerConfig(weeklyDigest, {
        WORKER_RUN_ON_START: "true",
      }).runOnStart,
      false,
    );

    assert.strictEqual(
      runner.getWorkerConfig(weeklyDigest, {
        WORKER_WEEKLY_DIGEST_RUN_ON_START: "true",
      }).runOnStart,
      true,
    );
  });

  it("uses safer local defaults for auto-sync and endpoint checks", async () => {
    const runner = await import(runnerUrl);
    const autoSync = runner.workerDefinitions["auto-sync"];
    const endpointCheck = runner.workerDefinitions["endpoint-check"];

    assert.strictEqual(
      runner.getWorkerConfig(
        autoSync,
        { WORKER_RUN_ON_START: "true" },
        { safeLocalDefaults: true },
      ).runOnStart,
      false,
    );
    assert.strictEqual(
      runner.getWorkerConfig(
        endpointCheck,
        { WORKER_RUN_ON_START: "true" },
        { safeLocalDefaults: true },
      ).runOnStart,
      false,
    );
    assert.strictEqual(
      runner.getWorkerConfig(
        autoSync,
        {
          WORKER_AUTO_SYNC_RUN_ON_START: "true",
        },
        { safeLocalDefaults: true },
      ).runOnStart,
      true,
    );
  });

  it("parses the safe local defaults option", async () => {
    const runner = await import(runnerUrl);
    const parsed = runner.parseRunnerArgs(["all", "--safe-local-defaults"]);

    assert.deepStrictEqual(
      parsed.workerNames,
      Object.keys(runner.workerDefinitions),
    );
    assert.strictEqual(parsed.safeLocalDefaults, true);
  });

  it("runs every selected worker once for --once all", async () => {
    const runner = await import(runnerUrl);
    const calls = [];
    const definitions = {
      first: {
        name: "first",
        intervalEnv: "FIRST_INTERVAL_MS",
        runOnStartEnv: "FIRST_RUN_ON_START",
        defaultIntervalMs: 1000,
        runOnStartDefault: true,
        run: async () => calls.push("first"),
      },
      second: {
        name: "second",
        intervalEnv: "SECOND_INTERVAL_MS",
        runOnStartEnv: "SECOND_RUN_ON_START",
        defaultIntervalMs: 1000,
        runOnStartDefault: true,
        run: async () => calls.push("second"),
      },
    };

    const parsed = runner.parseRunnerArgs(["all", "--once"], {}, definitions);
    assert.deepStrictEqual(parsed.workerNames, ["first", "second"]);
    assert.strictEqual(parsed.runOnce, true);

    const results = await runner.runWorkersOnce(parsed.workerNames, {
      definitions,
      log: silentLogger,
    });

    assert.deepStrictEqual(calls, ["first", "second"]);
    assert.deepStrictEqual(
      results.map((result) => result.status),
      ["success", "success"],
    );
  });

  it("stops timers, waits for active runs, closes the pool, and exits", async () => {
    const runner = await import(runnerUrl);
    let releaseRun;
    let runStarted = false;
    let closePoolCount = 0;
    const exited = [];
    const timers = [];
    const clearedTimers = [];
    const definitions = {
      test: {
        name: "test",
        cronEnv: "TEST_CRON",
        intervalEnv: "TEST_INTERVAL_MS",
        runOnStartEnv: "TEST_RUN_ON_START",
        defaultIntervalMs: 1000,
        runOnStartDefault: true,
        run: () =>
          new Promise((resolve) => {
            runStarted = true;
            releaseRun = resolve;
          }),
      },
    };

    const controller = runner.startRunner(["test"], {
      definitions,
      env: { TEST_CRON: "interval" },
      log: silentLogger,
      setIntervalFn: (callback, intervalMs) => {
        const timer = { callback, intervalMs };
        timers.push(timer);
        return timer;
      },
      clearIntervalFn: (timer) => clearedTimers.push(timer),
      closePool: async () => {
        closePoolCount += 1;
      },
      exitProcess: (exitCode) => exited.push(exitCode),
    });

    await delay();
    assert.strictEqual(runStarted, true);
    assert.strictEqual(timers.length, 1);

    const stopPromise = controller.stop(0, "test");
    await delay();

    assert.deepStrictEqual(clearedTimers, timers);
    assert.deepStrictEqual(exited, []);

    releaseRun();
    await stopPromise;

    assert.strictEqual(closePoolCount, 1);
    assert.deepStrictEqual(exited, [0]);
    assert.strictEqual(controller.activeRuns.size, 0);
  });

  it("starts a worker's listener beside its schedule and stops it before the pool closes", async () => {
    const runner = await import(runnerUrl);
    const events = [];
    const worker = {
      name: "test",
      cronEnv: "TEST_CRON",
      defaultCron: "*/5 * * * *",
      runOnStartEnv: "TEST_RUN_ON_START",
      run: async () => events.push("run"),
      startListener: async () => {
        events.push("listen");
        return { stop: async () => events.push("stop") };
      },
    };
    const start = (startListener) =>
      runner.startRunner(["test"], {
        definitions: { test: { ...worker, startListener } },
        env: {},
        log: silentLogger,
        setTimeoutFn: () => ({}),
        clearTimeoutFn: () => {},
        closePool: async () => events.push("close"),
        exitProcess: (exitCode) => events.push(exitCode),
      });

    await start(worker.startListener).stop(0, "test");
    assert.deepStrictEqual(events, ["listen", "stop", "close", 0]);

    // A listener that cannot start must not take the schedule down with it.
    events.length = 0;
    await start(async () => {
      throw new Error("no listener");
    }).stop(0, "test");
    assert.deepStrictEqual(events, ["close", 0]);

    const listening = Object.values(runner.workerDefinitions).filter(
      (definition) => definition.startListener,
    );
    assert.deepStrictEqual(listening.map(({ name }) => name), ["auto-sync"]);
  });

  it("schedules cron workers with timeouts and without startup runs by default", async () => {
    const runner = await import(runnerUrl);
    let runCount = 0;
    let closePoolCount = 0;
    const exited = [];
    const timeouts = [];
    const clearedTimeouts = [];
    const definitions = {
      test: {
        name: "test",
        cronEnv: "TEST_CRON",
        defaultCron: "*/5 * * * *",
        intervalEnv: "TEST_INTERVAL_MS",
        runOnStartEnv: "TEST_RUN_ON_START",
        defaultIntervalMs: 1000,
        runOnStartDefault: true,
        cronRunOnStartDefault: false,
        run: async () => {
          runCount += 1;
        },
      },
    };

    const controller = runner.startRunner(["test"], {
      definitions,
      env: {},
      log: silentLogger,
      setIntervalFn: () => {
        throw new Error("cron worker should not use setInterval");
      },
      setTimeoutFn: (callback, delayMs) => {
        const timer = { callback, delayMs };
        timeouts.push(timer);
        return timer;
      },
      clearTimeoutFn: (timer) => clearedTimeouts.push(timer),
      closePool: async () => {
        closePoolCount += 1;
      },
      exitProcess: (exitCode) => exited.push(exitCode),
    });

    assert.strictEqual(runCount, 0);
    assert.strictEqual(timeouts.length, 1);
    assert.strictEqual(typeof timeouts[0].delayMs, "number");

    await controller.stop(0, "test");

    assert.deepStrictEqual(clearedTimeouts, timeouts);
    assert.strictEqual(closePoolCount, 1);
    assert.deepStrictEqual(exited, [0]);
  });

  it("prevents overlapping runs for the same worker", async () => {
    const runner = await import(runnerUrl);

    let release;
    const worker = {
      name: "test-worker",
      run: () =>
        new Promise((resolve) => {
          release = resolve;
        }),
    };
    const state = { running: false };

    const firstRun = runner.runWorkerOnce(state, worker, {
      log: silentLogger,
      now: () => 1000,
    });
    assert.strictEqual(state.running, true);

    const secondRun = await runner.runWorkerOnce(state, worker, {
      log: silentLogger,
    });
    assert.strictEqual(secondRun.status, "skipped");

    release();
    const firstResult = await firstRun;
    assert.strictEqual(firstResult.status, "success");
    assert.strictEqual(state.running, false);
  });

  it("keeps raw job errors out of runner logs", async () => {
    const runner = await import(runnerUrl);
    const error = new Error("Untrusted provider response");
    const worker = {
      name: "test-worker",
      run: () => Promise.reject(error),
    };
    const entries = [];
    const result = await runner.runWorkerOnce({ running: false }, worker, {
      log: { ...silentLogger, error: (...args) => entries.push(args) },
      now: () => 1000,
    });
    assert.equal(result.status, "failed");
    assert.equal(result.error, error);
    assert.deepEqual(entries, [
      ["worker-runner-job-failure", { worker: "test-worker", trigger: "manual", durationMs: 0 }],
    ]);
  });

  it("lazy-loads worker modules only when the worker runs", async () => {
    const runner = await import(runnerUrl);
    let importCount = 0;
    let runCount = 0;

    const run = runner.createLazyWorkerRun(
      async () => {
        importCount += 1;
        return {
          job: () => {
            runCount += 1;
            return "done";
          },
        };
      },
      ({ job }) => job,
    );

    assert.strictEqual(importCount, 0);
    assert.strictEqual(runCount, 0);

    assert.strictEqual(await run(), "done");
    assert.strictEqual(importCount, 1);
    assert.strictEqual(runCount, 1);

    assert.strictEqual(await run(), "done");
    assert.strictEqual(importCount, 1);
    assert.strictEqual(runCount, 2);
  });

  it("does not statically import worker job modules", () => {
    const source = fs.readFileSync(runnerPath, "utf8");
    const workerModules = [
      "queue-manager",
      "delivery-worker",
      "auto-sync-worker",
      "endpoint-check-worker",
      "weekly-digest",
      "certops-worker",
    ];

    for (const moduleName of workerModules) {
      assert.doesNotMatch(
        source,
        new RegExp(`^import .*["']\\.\\/${moduleName}\\.js["'];?$`, "m"),
      );
      assert.match(source, new RegExp(`import\\("\\./${moduleName}\\.js"\\)`));
    }
  });
});
